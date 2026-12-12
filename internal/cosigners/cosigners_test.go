package cosigners_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/sunlight/internal/cosigners"
	"filippo.io/torchwood"
)

const (
	testRealm = cosigners.UntrustedValidationOnly
	prodRealm = cosigners.PubliclyTrusted
)

// newIssuer returns an issuer with a new key.
func newIssuer(t testing.TB, id, realm string) cosigners.Issuer {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	v, err := torchwood.NewCosignatureVerifierFromKey("oid/1.3.6.1.4.1."+id, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return cosigners.Issuer{
		ID:           id,
		Verifier:     v,
		Prefix:       "https://" + id + ".ca.example/logs",
		Realm:        realm,
		MinLogNumber: 1,
	}
}

// marshal returns the two files of a list with the given issuers.
func marshal(t testing.TB, issuers ...cosigners.Issuer) (jsonData, pemData []byte) {
	t.Helper()
	type entry struct {
		BaseID            string `json:"base_id"`
		BaseURL           string `json:"base_url"`
		Type              string `json:"type"`
		Realm             string `json:"realm,omitempty"`
		KeySHA256         string `json:"key_sha256"`
		MinLogNumber      int    `json:"min_log_number"`
		SafeToPruneBefore int64  `json:"safe_to_prune_before,omitempty"`
	}
	file := struct {
		Issuers []entry `json:"issuers"`
	}{Issuers: []entry{}}
	var keys bytes.Buffer
	for _, i := range issuers {
		spki, err := x509.MarshalPKIXPublicKey(i.Verifier.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(spki)
		file.Issuers = append(file.Issuers, entry{
			BaseID:            i.ID,
			BaseURL:           i.Prefix,
			Type:              "ISSUER",
			Realm:             i.Realm,
			KeySHA256:         hex.EncodeToString(hash[:]),
			MinLogNumber:      i.MinLogNumber,
			SafeToPruneBefore: i.SafeToPruneBefore,
		})
		pem.Encode(&keys, &pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	}
	jsonData, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return jsonData, keys.Bytes()
}

// describe returns the fields of issuers.
func describe(issuers []cosigners.Issuer) []string {
	s := []string{}
	for _, i := range issuers {
		s = append(s, fmt.Sprintf("%s %s %s %s %d %d", i.ID, i.Verifier, i.Prefix, i.Realm,
			i.MinLogNumber, i.SafeToPruneBefore))
	}
	return s
}

// TestPublished parses a copy of the list published by Chrome.
func TestPublished(t *testing.T) {
	jsonData, err := os.ReadFile(filepath.Join("testdata", "cosigners.json"))
	if err != nil {
		t.Fatal(err)
	}
	pemData, err := os.ReadFile(filepath.Join("testdata", "cosigners.pem"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := cosigners.Parse(jsonData, pemData)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Skipped) != 0 {
		t.Errorf("skipped issuers: %v", l.Skipped)
	}
	var got []string
	for _, i := range l.Issuers {
		if i.Verifier.Name() != "oid/1.3.6.1.4.1."+i.ID {
			t.Errorf("issuer %v is named %q", i.ID, i.Verifier.Name())
		}
		// The key of each issuer has the hash of its entry.
		spki, err := x509.MarshalPKIXPublicKey(i.Verifier.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(spki)
		if !strings.Contains(string(jsonData), hex.EncodeToString(hash[:])) {
			t.Errorf("the hash of the key of issuer %v is not in cosigners.json", i.ID)
		}
		got = append(got, fmt.Sprintf("%s %s %s %d %d", i.ID, i.Realm, i.Prefix, i.MinLogNumber, i.SafeToPruneBefore))
	}
	want := []string{
		"11129.11.99.3 UNTRUSTED_VALIDATION_ONLY https://ca1.test.mtcs.dev 1 0",
		"44494.3.1.3 UNTRUSTED_VALIDATION_ONLY https://log.mtc-staging.trustasia.com/44494.3.1.3 1 0",
		"44494.3.1.4 UNTRUSTED_VALIDATION_ONLY https://log.mtc-staging.trustasia.com/44494.3.1.4 1 0",
		"52580.200109.2.1 UNTRUSTED_VALIDATION_ONLY https://phase2.mtc.digicert.dev/plants 3 0",
		"6449.5.2.1.1 UNTRUSTED_VALIDATION_ONLY https://loga.mon.mtclabs.sectigo.com 1 0",
		"67775.1.1.1 UNTRUSTED_VALIDATION_ONLY https://mtc-ca.automation.navercloudtrust.com 1 0",
		"66252.128.1 UNTRUSTED_VALIDATION_ONLY https://testing-1.magnolia-ca.dev/log 1 0",
		"66252.128.2 UNTRUSTED_VALIDATION_ONLY https://testing-2.magnolia-ca.dev/log 1 0",
		"66252.128.3 UNTRUSTED_VALIDATION_ONLY https://testing-3.magnolia-ca.dev/log 1 0",
		"66252.128.4 UNTRUSTED_VALIDATION_ONLY https://testing-4.magnolia-ca.dev/log 1 0",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got issuers\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	var logs []string
	for _, log := range l.Issuers[3].Logs() {
		logs = append(logs, fmt.Sprintf("%s %s %d", log.Origin, log.Prefix, log.MinIndex))
	}
	wantLogs := []string{
		"oid/1.3.6.1.4.1.52580.200109.2.1.0.3 https://phase2.mtc.digicert.dev/plants/3 0",
		"oid/1.3.6.1.4.1.52580.200109.2.1.0.4 https://phase2.mtc.digicert.dev/plants/4 0",
		"oid/1.3.6.1.4.1.52580.200109.2.1.0.5 https://phase2.mtc.digicert.dev/plants/5 0",
	}
	if !slices.Equal(logs, wantLogs) {
		t.Errorf("got logs\n%s\nwant\n%s", strings.Join(logs, "\n"), strings.Join(wantLogs, "\n"))
	}
}

func TestParse(t *testing.T) {
	issuers := []cosigners.Issuer{
		newIssuer(t, "66252.99999.3", testRealm),
		newIssuer(t, "66252.99999.4", prodRealm),
		newIssuer(t, "66252.99999.5", ""),
	}
	issuers[1].MinLogNumber = 5
	issuers[2].SafeToPruneBefore = 2<<48 | 1000
	jsonData, pemData := marshal(t, issuers...)
	l, err := cosigners.Parse(jsonData, pemData)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Skipped) != 0 {
		t.Errorf("skipped issuers: %v", l.Skipped)
	}
	if got, want := describe(l.Issuers), describe(issuers); !slices.Equal(got, want) {
		t.Errorf("got issuers %q, want %q", got, want)
	}

	// The first log is the default, and a trailing slash is dropped.
	jsonData = bytes.Replace(jsonData, []byte(`"min_log_number": 1`), []byte(`"spec_version": "DRAFT07"`), 1)
	jsonData = bytes.Replace(jsonData, []byte(`.3.ca.example/logs"`), []byte(`.3.ca.example/logs/"`), 1)
	l, err = cosigners.Parse(jsonData, pemData)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := describe(l.Issuers), describe(issuers); !slices.Equal(got, want) || len(l.Skipped) != 0 {
		t.Errorf("got issuers %q, skipped %v, want %q", got, l.Skipped, want)
	}

	// A list with no issuers is valid.
	jsonData, pemData = marshal(t)
	if l, err := cosigners.Parse(jsonData, pemData); err != nil || len(l.Issuers) != 0 {
		t.Errorf("got %v, %v from an empty list", l, err)
	}
}

func TestLogs(t *testing.T) {
	const all = math.MaxInt64
	for _, tt := range []struct {
		minLogNumber      int
		safeToPruneBefore int64
		want              []int64 // minimum indices
	}{
		{1, 0, []int64{0, 0, 0, 0, 0}},
		{1, 1<<48 | 1000, []int64{1000, 0, 0, 0, 0}},
		{1, 1 << 48, []int64{0, 0, 0, 0, 0}},
		{1, 3<<48 | 512, []int64{all, all, 512, 0, 0}},
		{3, 3<<48 | 512, []int64{512, 0, 0}},
		{3, 2<<48 | 512, []int64{0, 0, 0}},
		{5, 5<<48 | (1<<48 - 1), []int64{1<<48 - 1}},
		{4, 6 << 48, []int64{all, all}},
	} {
		i := newIssuer(t, "66252.99999.3", testRealm)
		i.MinLogNumber, i.SafeToPruneBefore = tt.minLogNumber, tt.safeToPruneBefore
		logs := i.Logs()
		var got []int64
		for n, log := range logs {
			got = append(got, log.MinIndex)
			number := tt.minLogNumber + n
			if want := fmt.Sprintf("oid/1.3.6.1.4.1.66252.99999.3.0.%d", number); log.Origin != want {
				t.Errorf("got origin %q, want %q", log.Origin, want)
			}
			if want := fmt.Sprintf("https://66252.99999.3.ca.example/logs/%d", number); log.Prefix != want {
				t.Errorf("got prefix %q, want %q", log.Prefix, want)
			}
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("min_log_number %d, safe_to_prune_before %#x: got minimum indices %v, want %v",
				tt.minLogNumber, tt.safeToPruneBefore, got, tt.want)
		}
	}
}

func TestSkipped(t *testing.T) {
	good := newIssuer(t, "66252.99999.3", testRealm)
	good.SafeToPruneBefore = 1000
	other := newIssuer(t, "66252.99999.4", testRealm)
	goodJSON, goodPEM := marshal(t, good, other)
	_, otherPEM := marshal(t, other)
	edPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	edHash := sha256.Sum256(edSPKI)
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edSPKI})
	goodHash := strings.Split(strings.SplitN(string(goodJSON), `"key_sha256": "`, 2)[1], `"`)[0]

	// Each case breaks the entry of the first issuer. The second issuer is
	// still parsed.
	for name, tt := range map[string]struct {
		old, new string // in cosigners.json
		pem      []byte
		err      string
	}{
		"invalid ID":          {old: `"66252.99999.3"`, new: `"66252.x"`, err: "invalid base_id"},
		"leading zero":        {old: `"66252.99999.3"`, new: `"66252.099999.3"`, err: "invalid base_id"},
		"large component":     {old: `"66252.99999.3"`, new: `"66252.2147483648"`, err: "invalid base_id"},
		"duplicate ID":        {old: `"66252.99999.3"`, new: `"66252.99999.4"`, err: "used by 2 issuers"},
		"mirror":              {old: `"ISSUER"`, new: `"MIRROR"`, err: `type is "MIRROR"`},
		"invalid hash":        {old: goodHash, new: "abcd", err: "invalid key_sha256"},
		"missing key":         {pem: otherPEM, err: "is not in cosigners.pem"},
		"Ed25519 key":         {old: goodHash, new: hex.EncodeToString(edHash[:]), pem: slices.Concat(goodPEM, edPEM), err: "not an ML-DSA key"},
		"no URL":              {old: `"https://66252.99999.3.ca.example/logs"`, new: `""`, err: "invalid base_url"},
		"not an https URL":    {old: `"https://66252.99999.3.`, new: `"http://66252.99999.3.`, err: "invalid base_url"},
		"URL with a query":    {old: `.3.ca.example/logs"`, new: `.3.ca.example/logs?a=b"`, err: "invalid base_url"},
		"negative log number": {old: `"min_log_number": 1`, new: `"min_log_number": -1`, err: "invalid min_log_number"},
		"log number six":      {old: `"min_log_number": 1`, new: `"min_log_number": 6`, err: "invalid min_log_number"},
		"negative serial":     {old: `"safe_to_prune_before": 1000`, new: `"safe_to_prune_before": -1`, err: "invalid safe_to_prune_before"},
		"unknown key":         {old: goodHash, new: strings.Repeat("00", 32), err: "is not in cosigners.pem"},
	} {
		t.Run(name, func(t *testing.T) {
			jsonData, pemData := string(goodJSON), goodPEM
			if tt.old != "" {
				if !strings.Contains(jsonData, tt.old) {
					t.Fatalf("%q is not in cosigners.json", tt.old)
				}
				jsonData = strings.Replace(jsonData, tt.old, tt.new, 1)
			}
			if tt.pem != nil {
				pemData = tt.pem
			}
			l, err := cosigners.Parse([]byte(jsonData), pemData)
			if err != nil {
				t.Fatal(err)
			}
			if name == "duplicate ID" {
				if len(l.Issuers) != 0 || len(l.Skipped) != 2 {
					t.Fatalf("got %d issuers, skipped %v", len(l.Issuers), l.Skipped)
				}
			} else if len(l.Issuers) != 1 || l.Issuers[0].ID != other.ID || len(l.Skipped) != 1 {
				t.Fatalf("got %d issuers, skipped %v", len(l.Issuers), l.Skipped)
			}
			if !strings.Contains(l.Skipped[0].Error(), tt.err) {
				t.Errorf("got error %q, want one with %q", l.Skipped[0], tt.err)
			}
		})
	}

	// The whole list is rejected if either file is malformed.
	if _, err := cosigners.Parse(goodJSON[:len(goodJSON)/2], goodPEM); err == nil {
		t.Error("Parse of truncated cosigners.json returned no error")
	}
	if _, err := cosigners.Parse(goodJSON, goodPEM[:len(goodPEM)-100]); err == nil {
		t.Error("Parse of truncated cosigners.pem returned no error")
	}
}
