package ctlog_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"filippo.io/sunlight/internal/clientaddr"
	"filippo.io/sunlight/internal/ctlog"
	"github.com/prometheus/client_golang/prometheus"
)

func addPreChain(t *testing.T, tl *TestLog, ctx context.Context) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string][][]byte{
		"chain": {testPrecert, testIntermediate, testRoot}})
	fatalIfErr(t, err)
	req := httptest.NewRequestWithContext(ctx, "POST", "/ct/v1/add-pre-chain", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	tl.Log.Handler().ServeHTTP(rr, req)
	return rr
}

func TestClientDisconnect(t *testing.T) {
	tl := NewEmptyTestLog(t)
	logClient := tl.LogClient()

	// Submit a chain with the same issuers first, so that uploading the issuers
	// (the only operation before the pool wait that uses the request context)
	// is a no-op below.
	_, err := logClient.AddChain(context.Background(), testLeaf, testIntermediate, testRoot)
	fatalIfErr(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rr := addPreChain(t, tl, ctx)

	if rr.Code != 499 {
		t.Errorf("got status %d, expected 499", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "client went away") {
		t.Errorf("unexpected response body: %s", rr.Body.String())
	}
}

func TestBodyReadErrors(t *testing.T) {
	tl := NewEmptyTestLog(t)

	t.Run("TooLarge", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/ct/v1/add-chain",
			bytes.NewReader(make([]byte, 128*1024+1)))
		rr := httptest.NewRecorder()
		tl.Log.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("got status %d, expected 413", rr.Code)
		}
	})

	t.Run("Disconnected", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/ct/v1/add-chain",
			iotest.ErrReader(errors.New("connection reset by peer")))
		rr := httptest.NewRecorder()
		tl.Log.Handler().ServeHTTP(rr, req)
		if rr.Code != 499 {
			t.Errorf("got status %d, expected 499", rr.Code)
		}
	})
}

func TestBase64LineBreaks(t *testing.T) {
	tl := NewEmptyTestLog(t)
	tl.StartSequencer()

	// Some clients break the base64 encoding of the certificates into lines,
	// like in PEM.
	var chain []string
	for _, der := range [][]byte{testLeaf, testIntermediate, testRoot} {
		s := base64.StdEncoding.EncodeToString(der)
		var lines []string
		for len(s) > 64 {
			lines, s = append(lines, s[:64]), s[64:]
		}
		chain = append(chain, strings.Join(append(lines, s), "\n"))
	}
	body, err := json.Marshal(map[string][]string{"chain": chain})
	fatalIfErr(t, err)
	if !bytes.Contains(body, []byte(`\n`)) {
		t.Fatal("request has no line breaks")
	}

	req := httptest.NewRequest("POST", "/ct/v1/add-chain", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	tl.Log.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("got status %d, expected 200: %s", rr.Code, rr.Body)
	}
	tl.CheckLog(1)
}

func TestStoppedSequencerIsServerError(t *testing.T) {
	tl := NewEmptyTestLog(t)

	// A stopped sequencer delivers context.Canceled to every request waiting on
	// the pool, but that's a server error, not a client disconnection.
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		if err := tl.Log.RunSequencer(ctx, time.Hour); !errors.Is(err, context.Canceled) {
			t.Errorf("RunSequencer returned %v, expected context.Canceled", err)
		}
	}()
	cancel()
	<-stopped

	rr := addPreChain(t, tl, context.Background())

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("got status %d, expected 500", rr.Code)
	}
}

// submitChain submits chain from remoteAddr with userAgent, sequencing the pool
// until the request completes, and returns the response.
func submitChain(t *testing.T, tl *TestLog, remoteAddr, userAgent string, chain [][]byte) *httptest.ResponseRecorder {
	t.Helper()
	return submitChainThrough(t, tl, tl.Log.Handler(), remoteAddr, "", userAgent, chain)
}

// submitChainThrough is like submitChain, but serves the request through
// handler and sets the X-Forwarded-For header to forwardedFor, if not empty.
func submitChainThrough(t *testing.T, tl *TestLog, handler http.Handler, remoteAddr, forwardedFor, userAgent string, chain [][]byte) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string][][]byte{"chain": chain})
	fatalIfErr(t, err)
	req := httptest.NewRequest("POST", "/ct/v1/add-chain", bytes.NewReader(body))
	req.RemoteAddr = remoteAddr
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	req.Header.Set("User-Agent", userAgent)
	rr := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(rr, req)
	}()
	for {
		select {
		case <-done:
			return rr
		case <-time.After(10 * time.Millisecond):
			fatalIfErr(t, tl.Log.Sequence())
		}
	}
}

func TestDuplicateLimit(t *testing.T) {
	// testLeaf has embedded SCTs, so it's low priority, and the User-Agent
	// forces low priority anyway.
	chain := [][]byte{testLeaf, testIntermediate, testRoot}
	const crossPoster = "go-http-client/1.1 (ctlogs@google.com)"
	const a, b = "192.0.2.1:1234", "[2001:db8::1]:1234"

	t.Run("Disabled", func(t *testing.T) {
		tl := NewEmptyTestLog(t)
		for i := range 5 {
			if rr := submitChain(t, tl, a, crossPoster, chain); rr.Code != http.StatusOK {
				t.Fatalf("submission %d: got status %d, expected 200: %s", i, rr.Code, rr.Body)
			}
		}
	})

	t.Run("Enabled", func(t *testing.T) {
		tl := NewEmptyTestLog(t)
		tl.Log.SetDuplicateLimit(time.Minute, 2)

		// The first submission is sequenced, not deduplicated, so it's refunded.
		if rr := submitChain(t, tl, a, crossPoster, chain); rr.Code != http.StatusOK {
			t.Fatalf("got status %d, expected 200: %s", rr.Code, rr.Body)
		}
		// The next two are duplicates, and use up the burst.
		for i := range 2 {
			if rr := submitChain(t, tl, a, crossPoster, chain); rr.Code != http.StatusOK {
				t.Fatalf("duplicate %d: got status %d, expected 200: %s", i, rr.Code, rr.Body)
			}
		}
		// Now every low-priority request from the source is rejected, before
		// reaching the pool.
		rr := submitChain(t, tl, a, crossPoster, chain)
		if rr.Code != http.StatusTooManyRequests {
			t.Fatalf("got status %d, expected 429: %s", rr.Code, rr.Body)
		}
		// High-priority requests from the same source go through, and don't
		// count against its budget.
		hpChain, hpRoot := makeHighPriorityChain(t)
		fatalIfErr(t, tl.Log.SetRootsFromPEM(t.Context(), append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testRoot}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hpRoot})...)))
		if rr := submitChain(t, tl, a, "high-priority", hpChain); rr.Code != http.StatusOK {
			t.Fatalf("got status %d for high-priority chain, expected 200: %s", rr.Code, rr.Body)
		}
		if rr := submitChain(t, tl, a, "high-priority", hpChain); rr.Code != http.StatusOK {
			t.Fatalf("got status %d for high-priority duplicate, expected 200: %s", rr.Code, rr.Body)
		}
		// Other sources are unaffected.
		if rr := submitChain(t, tl, b, crossPoster, chain); rr.Code != http.StatusOK {
			t.Fatalf("got status %d from another source, expected 200: %s", rr.Code, rr.Body)
		}
		// Rejected requests are not charged, and the rejected source is still
		// rejected while its budget refills.
		if rr := submitChain(t, tl, a, crossPoster, chain); rr.Code != http.StatusTooManyRequests {
			t.Fatalf("got status %d, expected 429: %s", rr.Code, rr.Body)
		}
	})

	t.Run("BehindProxy", func(t *testing.T) {
		tl := NewEmptyTestLog(t)
		tl.Log.SetDuplicateLimit(time.Minute, 2)
		const proxy = "10.0.0.1:1234"
		h := clientaddr.NewHandler(true, tl.Log.Handler())

		// Use up the budget of the client forwarded by the proxy.
		for i := range 3 {
			if rr := submitChainThrough(t, tl, h, proxy, "192.0.2.1", crossPoster, chain); rr.Code != http.StatusOK {
				t.Fatalf("submission %d: got status %d, expected 200: %s", i, rr.Code, rr.Body)
			}
		}
		if rr := submitChainThrough(t, tl, h, proxy, "192.0.2.1", crossPoster, chain); rr.Code != http.StatusTooManyRequests {
			t.Fatalf("got status %d, expected 429: %s", rr.Code, rr.Body)
		}
		// Other clients behind the same proxy are unaffected, and only the
		// entry appended by the proxy counts.
		if rr := submitChainThrough(t, tl, h, proxy, "192.0.2.2", crossPoster, chain); rr.Code != http.StatusOK {
			t.Fatalf("got status %d from another client, expected 200: %s", rr.Code, rr.Body)
		}
		if rr := submitChainThrough(t, tl, h, proxy, "192.0.2.3, 192.0.2.1", crossPoster, chain); rr.Code != http.StatusTooManyRequests {
			t.Fatalf("got status %d with client-supplied entries, expected 429: %s", rr.Code, rr.Body)
		}
	})
}

func TestRejectedSubmissions(t *testing.T) {
	tl := NewEmptyTestLog(t)
	ctlog.ResetRejectedSubmissions()
	t.Cleanup(ctlog.ResetRejectedSubmissions)

	post := func(endpoint, addr, userAgent string, body []byte) int {
		req := httptest.NewRequest("POST", "/ct/v1/"+endpoint, bytes.NewReader(body))
		req.RemoteAddr = addr
		req.Header.Set("User-Agent", userAgent)
		rr := httptest.NewRecorder()
		tl.Log.Handler().ServeHTTP(rr, req)
		return rr.Code
	}
	reject := func(endpoint, addr, userAgent string, body []byte) {
		t.Helper()
		if code := post(endpoint, addr, userAgent, body); code != http.StatusBadRequest {
			t.Fatalf("got status %d, expected 400", code)
		}
	}
	request := func(chain [][]byte) []byte {
		body, err := json.Marshal(map[string][][]byte{"chain": chain})
		fatalIfErr(t, err)
		return body
	}
	type submission struct {
		Error, Message, Source string
		Count                  int
		First, Latest          time.Time
		Log, Endpoint          string
		UserAgent              string `json:"user_agent"`
		Chain                  [][]byte
		Body                   []byte
	}
	rejected := func() []submission {
		t.Helper()
		rr := httptest.NewRecorder()
		ctlog.RejectedSubmissionsHandler(rr, httptest.NewRequest("GET", "/debug/rejected", nil))
		var submissions []submission
		for line := range strings.Lines(rr.Body.String()) {
			var s submission
			fatalIfErr(t, json.Unmarshal([]byte(line), &s))
			submissions = append(submissions, s)
		}
		return submissions
	}
	// sources returns the source and count of each submission, in order.
	sources := func(submissions []submission) []string {
		var sources []string
		for _, s := range submissions {
			sources = append(sources, fmt.Sprintf("%s %d", s.Source, s.Count))
		}
		return sources
	}

	unknownChain, _ := makeHighPriorityChain(t)
	unknown := request(unknownChain)
	duplicate := request([][]byte{testLeaf, testIntermediate, testIntermediate})
	final := request([][]byte{testLeaf, testIntermediate})

	// Submissions that are not rejected as invalid are not recorded.
	if rr := submitChain(t, tl, "192.0.2.1:1234", "accepted", [][]byte{testLeaf, testIntermediate}); rr.Code != http.StatusOK {
		t.Fatalf("got status %d, expected 200: %s", rr.Code, rr.Body)
	}
	if code := post("add-chain", "192.0.2.1:1234", "large", make([]byte, 128*1024+1)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got status %d, expected 413", code)
	}
	if got := rejected(); len(got) != 0 {
		t.Fatalf("got %d submissions, expected none", len(got))
	}

	// A source has one entry for an error, with its latest submission.
	reject("add-chain", "192.0.2.1:1234", "first", unknown)
	reject("add-chain", "192.0.2.1:5678", "second", unknown)
	got := rejected()
	if len(got) != 1 {
		t.Fatalf("got %d submissions, expected 1", len(got))
	}
	s := got[0]
	if s.Error != "invalid chain: unknown-root" || !strings.HasPrefix(s.Message, "invalid chain: ") ||
		s.Source != "192.0.2.1/32" || s.Count != 2 || !s.First.Before(s.Latest) ||
		s.Log != "example.com/TestLog" || s.Endpoint != "add-chain" || s.UserAgent != "second" ||
		!slices.EqualFunc(s.Chain, unknownChain, bytes.Equal) || s.Body != nil {
		t.Errorf("unexpected submission: %+v", s)
	}

	// Errors are kept apart, and listed in alphabetical order.
	reject("add-chain", "192.0.2.1:1234", "test", duplicate)
	reject("add-pre-chain", "192.0.2.1:1234", "test", final)
	reject("add-chain", "192.0.2.1:1234", "test", []byte("\xff"))
	reject("add-chain", "192.0.2.1:1234", "test", []byte(`{"chain":[]}`))
	got = rejected()
	var errs []string
	for _, s := range got {
		errs = append(errs, s.Error+" "+s.Endpoint)
	}
	if exp := []string{
		"empty chain add-chain",
		"failed to parse request add-chain",
		"invalid chain: duplicate-cert add-chain",
		"invalid chain: endpoint-mismatch add-pre-chain",
		"invalid chain: unknown-root add-chain",
	}; !slices.Equal(errs, exp) {
		t.Fatalf("got errors %q, expected %q", errs, exp)
	}
	// A request without a chain is returned as it is.
	if s := got[0]; s.Chain != nil || string(s.Body) != `{"chain":[]}` {
		t.Errorf("unexpected submission: %+v", s)
	}
	if s := got[1]; s.Chain != nil || string(s.Body) != "\xff" {
		t.Errorf("unexpected submission: %+v", s)
	}
	if s := got[4]; s.Count != 2 || s.UserAgent != "second" {
		t.Errorf("unexpected submission: %+v", s)
	}

	// The last sixteen sources are listed, most recent first. A source that
	// keeps submitting does not push out the others.
	ctlog.ResetRejectedSubmissions()
	for i := 1; i <= 16; i++ {
		reject("add-chain", fmt.Sprintf("192.0.2.%d:1234", i), "test", unknown)
	}
	for range 20 {
		reject("add-chain", "192.0.2.3:1234", "test", unknown)
	}
	exp := []string{"192.0.2.3/32 21"}
	for i := 16; i >= 1; i-- {
		if i != 3 {
			exp = append(exp, fmt.Sprintf("192.0.2.%d/32 1", i))
		}
	}
	if got := sources(rejected()); !slices.Equal(got, exp) {
		t.Errorf("got sources %q, expected %q", got, exp)
	}
	// A new source takes the place of the one that submitted the longest ago,
	// which starts over if it comes back.
	reject("add-chain", "[2001:db8:0:1::2]:1234", "test", unknown)
	reject("add-chain", "192.0.2.1:1234", "test", unknown)
	exp = slices.Concat([]string{"192.0.2.1/32 1", "2001:db8:0:1::/64 1"}, exp[:14])
	if got := sources(rejected()); !slices.Equal(got, exp) {
		t.Errorf("got sources %q, expected %q", got, exp)
	}

	// A long User-Agent is cut short.
	reject("add-chain", "192.0.2.1:1234", strings.Repeat("a", 1000), unknown)
	if s := rejected()[0]; s.UserAgent != strings.Repeat("a", 256) {
		t.Errorf("got a User-Agent of %d bytes, expected 256", len(s.UserAgent))
	}
}

func TestBlockedSPKIs(t *testing.T) {
	spki := func(der []byte) [32]byte {
		cert, err := x509.ParseCertificate(der)
		fatalIfErr(t, err)
		return sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	}
	leChain := [][]byte{testLeaf, testIntermediate, testRoot}
	hpChain, hpRoot := makeHighPriorityChain(t)
	const client = "192.0.2.1:1234"

	tl := NewEmptyTestLog(t)
	fatalIfErr(t, tl.Log.SetRootsFromPEM(t.Context(), append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testRoot}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hpRoot})...)))

	// Block the intermediate of one chain and the root of the other, which
	// must be checked even if omitted from the submission.
	tl.Config.BlockedSPKIs = [][32]byte{spki(testIntermediate), spki(hpRoot)}
	for _, chain := range [][][]byte{leChain, hpChain, hpChain[:1]} {
		rr := submitChain(t, tl, client, "test", chain)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("got status %d for chain of length %d, expected 400: %s", rr.Code, len(chain), rr.Body)
		}
		if !strings.Contains(rr.Body.String(), "blocked key") {
			t.Errorf("unexpected response body: %s", rr.Body)
		}
	}
	// Rejected chains must not have reached the pool.
	fatalIfErr(t, tl.Log.Sequence())
	tl.CheckLog(0)
	// The reason for the rejection is in the error label of the metrics.
	if errs := addChainErrors(t, tl); !slices.Equal(errs, []string{"invalid chain: blocked-key"}) {
		t.Errorf("unexpected error labels: %q", errs)
	}

	tl.Config.BlockedSPKIs = [][32]byte{spki(hpChain[0])}
	if rr := submitChain(t, tl, client, "test", hpChain); rr.Code != http.StatusBadRequest {
		t.Fatalf("got status %d with blocked leaf key, expected 400: %s", rr.Code, rr.Body)
	}
	if rr := submitChain(t, tl, client, "test", leChain); rr.Code != http.StatusOK {
		t.Fatalf("got status %d for unrelated chain, expected 200: %s", rr.Code, rr.Body)
	}
	tl.CheckLog(1)

	// Chains already in the log are rejected too, rather than deduplicated.
	tl.Config.BlockedSPKIs = [][32]byte{spki(testIntermediate)}
	if rr := submitChain(t, tl, client, "test", leChain); rr.Code != http.StatusBadRequest {
		t.Fatalf("got status %d for logged chain, expected 400: %s", rr.Code, rr.Body)
	}
	tl.CheckLog(1)
}

// addChainErrors returns the sorted non-empty values of the error label of the
// add-chain requests counter.
func addChainErrors(t *testing.T, tl *TestLog) []string {
	t.Helper()
	registry := prometheus.NewRegistry()
	registry.MustRegister(tl.Log.Metrics()...)
	families, err := registry.Gather()
	fatalIfErr(t, err)
	var errs []string
	for _, family := range families {
		if family.GetName() != "addchain_requests_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "error" && label.GetValue() != "" {
					errs = append(errs, label.GetValue())
				}
			}
		}
	}
	slices.Sort(errs)
	return slices.Compact(errs)
}

// makeHighPriorityChain returns a freshly issued certificate chain, which is
// high priority because it has no SCTs and isn't backdated, and the DER of its
// self-signed root, to be added to the log's trusted roots.
func makeHighPriorityChain(t *testing.T) (chain [][]byte, root []byte) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fatalIfErr(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test High-Priority Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	root, err = x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	fatalIfErr(t, err)
	rootCert, err := x509.ParseCertificate(root)
	fatalIfErr(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fatalIfErr(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "high-priority.example.com"},
		DNSNames:     []string{"high-priority.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leaf, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	fatalIfErr(t, err)
	return [][]byte{leaf, root}, root
}

func TestPrecertSigningCertificate(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		fatalIfErr(t, err)
		return k
	}
	issue := func(tmpl, parent *x509.Certificate, pub, priv any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
		fatalIfErr(t, err)
		cert, err := x509.ParseCertificate(der)
		fatalIfErr(t, err)
		return cert
	}

	rootKey := newKey()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Precert Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	root := issue(rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)

	preIssuerKey := newKey()
	preIssuer := issue(&x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Precertificate Signing Certificate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4}},
	}, root, &preIssuerKey.PublicKey, rootKey)

	leafKey := newKey()
	precertTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "precert.example.com"},
		DNSNames:     []string{"precert.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3},
			Critical: true,
			Value:    asn1.NullBytes,
		}},
	}

	tl := NewEmptyTestLog(t)
	fatalIfErr(t, tl.Log.SetRootsFromPEM(t.Context(),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})))
	submit := func(chain ...*x509.Certificate) *httptest.ResponseRecorder {
		var ders [][]byte
		for _, c := range chain {
			ders = append(ders, c.Raw)
		}
		body, err := json.Marshal(map[string][][]byte{"chain": ders})
		fatalIfErr(t, err)
		req := httptest.NewRequest("POST", "/ct/v1/add-pre-chain", bytes.NewReader(body))
		rr := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			tl.Log.Handler().ServeHTTP(rr, req)
		}()
		for {
			select {
			case <-done:
				return rr
			case <-time.After(10 * time.Millisecond):
				fatalIfErr(t, tl.Log.Sequence())
			}
		}
	}

	precert := issue(precertTmpl, preIssuer, &leafKey.PublicKey, preIssuerKey)
	rr := submit(precert, preIssuer, root)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("got status %d, expected 400: %s", rr.Code, rr.Body)
	}
	if !strings.Contains(rr.Body.String(), "Precertificate Signing Certificates are not supported") {
		t.Errorf("unexpected response body: %s", rr.Body)
	}
	fatalIfErr(t, tl.Log.Sequence())
	tl.CheckLog(0)

	// The same precertificate issued directly by the root is accepted.
	precert = issue(precertTmpl, root, &leafKey.PublicKey, rootKey)
	if rr := submit(precert, root); rr.Code != http.StatusOK {
		t.Fatalf("got status %d, expected 200: %s", rr.Code, rr.Body)
	}
	tl.CheckLog(1)
}

func TestGetRoots(t *testing.T) {
	rootsPEM := func(certs ...[]byte) []byte {
		var buf bytes.Buffer
		for _, cert := range certs {
			fatalIfErr(t, pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert}))
		}
		return buf.Bytes()
	}
	expectRoots := func(tl *TestLog, expected ...[]byte) {
		t.Helper()
		rr := httptest.NewRecorder()
		tl.Log.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/ct/v1/get-roots", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("got status %d, expected 200: %s", rr.Code, rr.Body)
		}
		var res struct {
			Certificates [][]byte `json:"certificates"`
		}
		fatalIfErr(t, json.Unmarshal(rr.Body.Bytes(), &res))
		if !slices.EqualFunc(res.Certificates, expected, bytes.Equal) {
			t.Errorf("got %d roots, expected %d: %s", len(res.Certificates), len(expected), rr.Body)
		}
	}

	tl := NewEmptyTestLog(t)
	expectRoots(tl, testRoot)

	fatalIfErr(t, tl.Log.SetRootsFromPEM(t.Context(), rootsPEM(testRoot, testIntermediate)))
	expectRoots(tl, testRoot, testIntermediate)

	// An update that fails to persist doesn't take effect.
	backend := tl.Config.Backend.(*MemoryBackend)
	backend.UploadCallback = func(key string, data []byte) (apply bool, err error) {
		return false, errors.New("upload failed")
	}
	if err := tl.Log.SetRootsFromPEM(t.Context(), rootsPEM(testRoot)); err == nil {
		t.Fatal("expected roots update to fail")
	}
	backend.UploadCallback = nil
	expectRoots(tl, testRoot, testIntermediate)

	// Roots with keys other than RSA or ECDSA are left out.
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	fatalIfErr(t, err)
	edTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Ed25519 Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	edRoot, err := x509.CreateCertificate(rand.Reader, edTmpl, edTmpl, edKey.Public(), edKey)
	fatalIfErr(t, err)
	fatalIfErr(t, tl.Log.SetRootsFromPEM(t.Context(), rootsPEM(edRoot, testIntermediate)))
	expectRoots(tl, testIntermediate)

	// An update that would leave no roots fails and doesn't take effect.
	if err := tl.Log.SetRootsFromPEM(t.Context(), rootsPEM(edRoot)); err == nil {
		t.Fatal("expected roots update to fail")
	}
	expectRoots(tl, testIntermediate)

	// The roots are persisted and served again after a restart.
	tl = ReloadLog(t, tl)
	expectRoots(tl, testIntermediate)
}

func TestUnsupportedAlgorithms(t *testing.T) {
	issue := func(tmpl, parent *x509.Certificate, pub, priv any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
		fatalIfErr(t, err)
		cert, err := x509.ParseCertificate(der)
		fatalIfErr(t, err)
		return cert
	}
	caTmpl := func(name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "algorithms.example.com"},
		DNSNames:     []string{"algorithms.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fatalIfErr(t, err)
	root := issue(caTmpl("Test Root"), caTmpl("Test Root"), &rootKey.PublicKey, rootKey)
	_, edIntermediateKey, err := ed25519.GenerateKey(rand.Reader)
	fatalIfErr(t, err)
	edIntermediate := issue(caTmpl("Test Ed25519 Intermediate"), root, edIntermediateKey.Public(), rootKey)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fatalIfErr(t, err)
	_, edLeafKey, err := ed25519.GenerateKey(rand.Reader)
	fatalIfErr(t, err)

	tl := NewEmptyTestLog(t)
	fatalIfErr(t, tl.Log.SetRootsFromPEM(t.Context(),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})))
	expectRejected := func(reason string, chain ...*x509.Certificate) {
		t.Helper()
		var ders [][]byte
		for _, c := range chain {
			ders = append(ders, c.Raw)
		}
		rr := submitChain(t, tl, "192.0.2.1:1234", "test", ders)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("got status %d, expected 400: %s", rr.Code, rr.Body)
		}
		if !strings.Contains(rr.Body.String(), reason) {
			t.Errorf("unexpected response body: %s", rr.Body)
		}
	}

	// An Ed25519 leaf key with an ECDSA signature.
	expectRejected("unsupported public key algorithm", issue(leafTmpl, root, edLeafKey.Public(), rootKey), root)
	// An ECDSA leaf key with an Ed25519 signature.
	expectRejected("unsupported signature algorithm", issue(leafTmpl, edIntermediate, &leafKey.PublicKey, edIntermediateKey), edIntermediate, root)
	fatalIfErr(t, tl.Log.Sequence())
	tl.CheckLog(0)

	leaf := issue(leafTmpl, root, &leafKey.PublicKey, rootKey)
	if rr := submitChain(t, tl, "192.0.2.1:1234", "test", [][]byte{leaf.Raw, root.Raw}); rr.Code != http.StatusOK {
		t.Fatalf("got status %d, expected 200: %s", rr.Code, rr.Body)
	}
	tl.CheckLog(1)
}

func TestNameString(t *testing.T) {
	attribute := func(value string, oid ...int) pkix.RelativeDistinguishedNameSET {
		return pkix.RelativeDistinguishedNameSET{{Type: oid, Value: value}}
	}
	for _, tt := range []struct {
		name pkix.RDNSequence
		want string
	}{
		{nil, ""},
		{pkix.Name{Country: []string{"US"}, Organization: []string{"Let's Encrypt"}, CommonName: "E7"}.ToRDNSequence(),
			"C=US, O=Let's Encrypt, CN=E7"},
		{pkix.Name{
			Country:            []string{"IT"},
			Province:           []string{"RM"},
			Locality:           []string{"Roma"},
			StreetAddress:      []string{"Via Example 1"},
			PostalCode:         []string{"00100"},
			Organization:       []string{"Example"},
			OrganizationalUnit: []string{"Unit 1", "Unit 2"},
			CommonName:         "Example Root",
			SerialNumber:       "123",
		}.ToRDNSequence(), "C=IT, ST=RM, L=Roma, streetAddress=Via Example 1, postalCode=00100, " +
			"O=Example, OU=Unit 1, OU=Unit 2, CN=Example Root, serialNumber=123"},
		// The attributes are in the order of the encoding, and the ones
		// without a name are listed by OID.
		{pkix.RDNSequence{
			attribute("ca@example.com", 1, 2, 840, 113549, 1, 9, 1),
			attribute("Example Root", 2, 5, 4, 3),
			attribute("VATIT-00000000000", 2, 5, 4, 97),
			attribute("Example", 2, 5, 4, 10),
			attribute("IT", 2, 5, 4, 6),
		}, "1.2.840.113549.1.9.1=ca@example.com, CN=Example Root, 2.5.4.97=VATIT-00000000000, O=Example, C=IT"},
	} {
		der, err := asn1.Marshal(tt.name)
		fatalIfErr(t, err)
		if got := ctlog.NameString(der); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
	// A T61String is read as ISO 8859-1.
	der := []byte{0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x14, 0x03, 0xc4, 0xd6, 0xdc}
	if got, want := ctlog.NameString(der), "CN=ÄÖÜ"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// A name that can't be parsed is returned in hex.
	if got, want := ctlog.NameString([]byte("name")), "6e616d65"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
