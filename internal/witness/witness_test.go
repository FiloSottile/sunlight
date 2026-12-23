package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/signer"
	"filippo.io/torchwood"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// memLockBackend is an in-memory [ctlog.LockBackend] for tests.
type memLockBackend struct {
	mu sync.Mutex
	m  map[[sha256.Size]byte][]byte
}

type memCheckpoint struct {
	logID [sha256.Size]byte
	data  []byte
}

func (c *memCheckpoint) Bytes() []byte { return c.data }

func newMemLockBackend() *memLockBackend {
	return &memLockBackend{m: make(map[[sha256.Size]byte][]byte)}
}

func (b *memLockBackend) Fetch(ctx context.Context, logID [sha256.Size]byte) (ctlog.LockedCheckpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.m[logID]
	if !ok {
		return nil, ctlog.ErrLogNotFound
	}
	return &memCheckpoint{logID: logID, data: data}, nil
}

func (b *memLockBackend) Create(ctx context.Context, logID [sha256.Size]byte, new []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[logID]; ok {
		return fmt.Errorf("log %x already exists", logID)
	}
	b.m[logID] = new
	return nil
}

func (b *memLockBackend) Replace(ctx context.Context, old ctlog.LockedCheckpoint, new []byte) (ctlog.LockedCheckpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	oldc := old.(*memCheckpoint)
	cur, ok := b.m[oldc.logID]
	if !ok {
		return nil, fmt.Errorf("log %x not found", oldc.logID)
	}
	if !bytes.Equal(cur, oldc.data) {
		return nil, fmt.Errorf("log %x has changed", oldc.logID)
	}
	b.m[oldc.logID] = new
	return &memCheckpoint{logID: oldc.logID, data: new}, nil
}

// memBackend is an in-memory [ctlog.Backend] for tests.
type memBackend struct {
	mu sync.Mutex
	m  map[string][]byte
}

func newMemBackend() *memBackend {
	return &memBackend{m: make(map[string][]byte)}
}

func (b *memBackend) Upload(ctx context.Context, key string, data []byte, opts *ctlog.UploadOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[key] = bytes.Clone(data)
	return nil
}

func (b *memBackend) Fetch(ctx context.Context, key string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.m[key]
	if !ok {
		return nil, fmt.Errorf("key %q: %w", key, fs.ErrNotExist)
	}
	return bytes.Clone(data), nil
}

func (b *memBackend) Discard(ctx context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, key)
	return nil
}

func (b *memBackend) Metrics() []prometheus.Collector { return nil }

// testKeys holds the raw signers behind a test Config, so tests can verify
// cosignatures and rebuild the Config on simulated restarts.
type testKeys struct {
	ed25519, mldsa, mirror *torchwood.CosignatureSigner
}

var testConfigKeys sync.Map // *Config -> *testKeys

func ed25519Signer(w *Witness) *torchwood.CosignatureSigner { return configKeys(w.c).ed25519 }
func mldsaSigner(w *Witness) *torchwood.CosignatureSigner   { return configKeys(w.c).mldsa }
func mirrorSigner(w *Witness) *torchwood.CosignatureSigner  { return configKeys(w.c).mirror }

func configKeys(c *Config) *testKeys {
	keys, _ := testConfigKeys.Load(c)
	return keys.(*testKeys)
}

// newTestConfig returns a Config for example.com/witness (Ed25519 and
// ML-DSA-44) on fresh in-memory backends, with an example.com/mirror key if
// mirror is true.
func newTestConfig(t *testing.T, mirror bool) *Config {
	t.Helper()
	keys := &testKeys{}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	fatalIfErr(t, err)
	keys.ed25519, err = torchwood.NewCosignatureSigner("example.com/witness", ed25519Key)
	fatalIfErr(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	keys.mldsa, err = torchwood.NewCosignatureSigner("example.com/witness", mldsaKey)
	fatalIfErr(t, err)
	if mirror {
		mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
		fatalIfErr(t, err)
		keys.mirror, err = torchwood.NewCosignatureSigner("example.com/mirror", mirrorKey)
		fatalIfErr(t, err)
	}
	return newConfigWithKeys(t, keys, newMemBackend(), newMemLockBackend())
}

// restartConfig returns a new Config with c's keys and backends on a fresh
// signer.Software, invalidating receipts just like a process restart.
func restartConfig(t *testing.T, c *Config) *Config {
	t.Helper()
	config := newConfigWithKeys(t, configKeys(c), c.Backend, c.Lock)
	config.MirrorPath = c.MirrorPath
	return config
}

func newConfigWithKeys(t *testing.T, keys *testKeys, backend ctlog.Backend, lock ctlog.LockBackend) *Config {
	t.Helper()
	config := &Config{
		ID:      "https://example.com/witness",
		Backend: backend,
		Lock:    lock,
		Log:     slog.New(testLogHandler(t)),
	}
	s := signer.NewSoftware(lock)
	var err error
	config.View, err = s.View(config.ID)
	fatalIfErr(t, err)
	for _, cs := range []*torchwood.CosignatureSigner{keys.ed25519, keys.mldsa} {
		if cs == nil {
			continue
		}
		k, err := s.Key(t.Context(), config.View, cs, true)
		fatalIfErr(t, err)
		config.WitnessKeys = append(config.WitnessKeys, k)
	}
	if keys.mirror != nil {
		config.MirrorKey, err = s.Key(t.Context(), config.View, keys.mirror, true)
		fatalIfErr(t, err)
		config.MirrorPath = "mirror"
	}
	testConfigKeys.Store(config, keys)
	t.Cleanup(func() { testConfigKeys.Delete(config) })
	return config
}

// newTestWitness returns a Witness named example.com/witness, already configured
// to witness origin with the given log verifier key.
func newTestWitness(t *testing.T, origin, vkey string) *Witness {
	t.Helper()
	w, err := NewWitness(context.Background(), newTestConfig(t, false))
	fatalIfErr(t, err)
	addTestLogs(t, w, Log{Origin: origin, VKey: vkey})
	return w
}

// addTestLogs adds logs to the witness with AddLogs, and checks that none of
// them was skipped.
func addTestLogs(t *testing.T, w *Witness, logs ...Log) {
	t.Helper()
	fatalIfErr(t, w.AddLogs(context.Background(), "test", logs))
	for _, log := range logs {
		if l, ok := w.metaForOrigin(log.Origin); !ok || log.Mirror && !l.Mirror {
			t.Fatalf("AddLogs skipped %q", log.Origin)
		}
	}
}

// addCheckpoint posts an add-checkpoint request body to the witness Handler and
// returns the response status code and body.
func addCheckpoint(t *testing.T, w *Witness, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/add-checkpoint", strings.NewReader(body))
	rec := httptest.NewRecorder()
	w.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// signSubtree posts a sign-subtree request body to the witness Handler and
// returns the response status code and body.
func signSubtree(t *testing.T, w *Witness, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/sign-subtree", strings.NewReader(body))
	rec := httptest.NewRecorder()
	w.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// sigsumOrigin and sigsumKey are the log used by the add-checkpoint.hurl test
// vectors in torchwood, reused here. The checkpoints and consistency proofs in
// TestAddCheckpoint are signed by the corresponding (gentest) private key.
const sigsumOrigin = "sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562"
const sigsumKey = "ffdc2d4d98e4124d3feaf788c0c2f9abfd796083d1f0495437f302ec79cf100f"

func TestAddCheckpoint(t *testing.T) {
	vkey, err := note.NewEd25519VerifierKey(sigsumOrigin, mustDecodeHex(t, sigsumKey))
	fatalIfErr(t, err)
	w := newTestWitness(t, sigsumOrigin, vkey)

	tests := []struct {
		name     string
		body     string
		wantCode int
		wantBody string
	}{
		{
			name: "first cosignature at size 1",
			body: `old 0

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
1
KgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIom7fPZTqpxWWhyjWduBvTvGVqsokMbqTArsQilegKoFBJQjUFAmQ0+YeSPM3wfUQMFSzVnnNuWRTYrajXpNUbIQY=
`,
			wantCode: http.StatusOK,
			wantBody: "— example.com/witness",
		},
		{
			name: "invalid signature",
			body: `old 1
KgEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
KgIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
3
RcCI1Nk56ZcSmIEfIn0SleqtV7uvrlXNccFx595Iwl0=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIom2VbtIcdFbwFAy1n7s6IkAxIY6J/GQOTuZF2ORV39d75cbAj2aQYwyJre36kezNobZs4SUUdrcawfAB8WVrx6gx=
`,
			wantCode: http.StatusForbidden,
			wantBody: "invalid signature",
		},
		{
			name: "unknown log",
			body: `old 1
KgEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
KgIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e563
3
RcCI1Nk56ZcSmIEfIn0SleqtV7uvrlXNccFx595Iwl0=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e563 UgIom2VbtIcdFbwFAy1n7s6IkAxIY6J/GQOTuZF2ORV39d75cbAj2aQYwyJre36kezNobZs4SUUdrcawfAB8WVrx6go=
`,
			wantCode: http.StatusNotFound,
			wantBody: "unknown log",
		},
		{
			name: "missing consistency proof",
			body: `old 1

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
3
RcCI1Nk56ZcSmIEfIn0SleqtV7uvrlXNccFx595Iwl0=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIom2VbtIcdFbwFAy1n7s6IkAxIY6J/GQOTuZF2ORV39d75cbAj2aQYwyJre36kezNobZs4SUUdrcawfAB8WVrx6go=
`,
			wantCode: http.StatusUnprocessableEntity,
			wantBody: "consistency proof",
		},
		{
			name: "wrong consistency proof",
			body: `old 1
KgEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
KgIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABA=

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
3
RcCI1Nk56ZcSmIEfIn0SleqtV7uvrlXNccFx595Iwl0=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIom2VbtIcdFbwFAy1n7s6IkAxIY6J/GQOTuZF2ORV39d75cbAj2aQYwyJre36kezNobZs4SUUdrcawfAB8WVrx6go=
`,
			wantCode: http.StatusUnprocessableEntity,
			wantBody: "consistency proof",
		},
		{
			name: "grow to size 3",
			body: `old 1
KgEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
KgIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
3
RcCI1Nk56ZcSmIEfIn0SleqtV7uvrlXNccFx595Iwl0=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIom2VbtIcdFbwFAy1n7s6IkAxIY6J/GQOTuZF2ORV39d75cbAj2aQYwyJre36kezNobZs4SUUdrcawfAB8WVrx6go=
`,
			wantCode: http.StatusOK,
			wantBody: "— example.com/witness",
		},
		{
			name: "old size doesn't match current",
			body: `old 1
KgEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
+fUDV+k970B4I3uKrqJM4aP1lloPZP8mvr2Z4wRw2LI=
KgQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
5
QrtXrQZCCvpIgsSmOsah7HdICzMLLyDfxToMql9WTjY=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIomw/EOJmWi0i1FQsOj+etB7F8IccFam/jgd6wzRns4QPVmyEZtdvl1U2KEmLOZ/ASRcWJi0tW90dJWAShei7sDww=
`,
			wantCode: http.StatusConflict,
			wantBody: "3\n",
		},
		{
			name: "grow to size 5",
			body: `old 3
KgIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
KgMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
wgiIFdZfYNv6WU1OllBKsWnLYIS/DBMqt8Uh/S4OukE=
KgQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
5
QrtXrQZCCvpIgsSmOsah7HdICzMLLyDfxToMql9WTjY=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIomw/EOJmWi0i1FQsOj+etB7F8IccFam/jgd6wzRns4QPVmyEZtdvl1U2KEmLOZ/ASRcWJi0tW90dJWAShei7sDww=
`,
			wantCode: http.StatusOK,
			wantBody: "— example.com/witness",
		},
		{
			name: "old size 0 doesn't match current",
			body: `old 0

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
5
QrtXrQZCCvpIgsSmOsah7HdICzMLLyDfxToMql9WTjY=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIomw/EOJmWi0i1FQsOj+etB7F8IccFam/jgd6wzRns4QPVmyEZtdvl1U2KEmLOZ/ASRcWJi0tW90dJWAShei7sDww=
`,
			wantCode: http.StatusConflict,
			wantBody: "5\n",
		},
		{
			name: "syntactically invalid note",
			body: `old 5

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
5
QrtXrQZCCvpIgsSmOsah7HdICzMLLyDfxToMql9WTjY=
`,
			wantCode: http.StatusBadRequest,
			wantBody: "invalid input",
		},
		{
			name: "invalid checkpoint body",
			body: `old 5

sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562
five
KgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=

— sigsum.org/v1/tree/4d6d8825a6bb689d459628312889dfbb0bcd41b5211d9e1ce768b0ff0309e562 UgIom4JTC2MerrFcJ5xDcWHzRPVB6zzGBIw4OFqcKDflqjH4q4xY5vMxUxyczvdIlEwFYf7ivQU4KoWan2bLmzLx0go=
`,
			wantCode: http.StatusBadRequest,
			wantBody: "invalid checkpoint",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, body := addCheckpoint(t, w, tt.body)
			if code != tt.wantCode {
				t.Errorf("got status %d, want %d (body %q)", code, tt.wantCode, body)
			}
			if !strings.Contains(body, tt.wantBody) {
				t.Errorf("body %q does not contain %q", body, tt.wantBody)
			}
			if tt.wantCode == http.StatusOK {
				// A successful cosignature must be uploaded to Backend at
				// <origin hash>/checkpoint and match View's head.
				key := OriginHash(sigsumOrigin) + "/checkpoint"
				got, err := w.c.Backend.Fetch(context.Background(), key)
				fatalIfErr(t, err)
				n, err := note.Open(got, note.VerifierList(ed25519Signer(w).Verifier(), mldsaSigner(w).Verifier()))
				fatalIfErr(t, err)
				c, err := torchwood.ParseCheckpoint(n.Text)
				fatalIfErr(t, err)
				head, err := w.c.View.Head(context.Background(), sigsumOrigin)
				fatalIfErr(t, err)
				if c.Tree != head || len(n.Sigs) != 2 {
					t.Errorf("backend checkpoint does not match the head of the view %v:\n%s", head, got)
				}
			}
		})
	}
}

// newTestLog returns a note signer for a log and the corresponding vkey, for
// tests that need to sign their own checkpoints.
func newTestLog(t *testing.T, origin string) (note.Signer, string) {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	fatalIfErr(t, err)
	signer, err := note.NewSigner(skey)
	fatalIfErr(t, err)
	return signer, vkey
}

// treeHash returns the RFC 6962 Merkle tree hash of the given leaves.
func treeHash(t *testing.T, leaves [][]byte) tlog.Hash {
	t.Helper()
	var hashes []tlog.Hash
	r := tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(indexes))
		for i, x := range indexes {
			out[i] = hashes[x]
		}
		return out, nil
	})
	for i, leaf := range leaves {
		h, err := tlog.StoredHashes(int64(i), leaf, r)
		fatalIfErr(t, err)
		hashes = append(hashes, h...)
	}
	h, err := tlog.TreeHash(int64(len(leaves)), r)
	fatalIfErr(t, err)
	return h
}

// signCheckpoint produces a checkpoint note for a tree over the given leaves,
// signed by signer. extension, if non-empty, is appended as checkpoint
// extension lines and must end with a newline.
func signCheckpoint(t *testing.T, signer note.Signer, origin string, leaves [][]byte, extension string) []byte {
	t.Helper()
	text := torchwood.Checkpoint{
		Origin:    origin,
		Tree:      tlog.Tree{N: int64(len(leaves)), Hash: treeHash(t, leaves)},
		Extension: extension,
	}.String()
	signed, err := note.Sign(&note.Note{Text: text}, signer)
	fatalIfErr(t, err)
	return signed
}

// signTree signs a checkpoint for an arbitrary tree (size and root hash),
// allowing tests to construct otherwise-invalid checkpoints, such as a
// size-zero tree with a non-empty root.
func signTree(t *testing.T, signer note.Signer, origin string, tree tlog.Tree) []byte {
	t.Helper()
	text := torchwood.Checkpoint{Origin: origin, Tree: tree}.String()
	signed, err := note.Sign(&note.Note{Text: text}, signer)
	fatalIfErr(t, err)
	return signed
}

// request builds an add-checkpoint request body.
func request(oldSize int64, proof []string, signedCheckpoint []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "old %d\n", oldSize)
	for _, p := range proof {
		b.WriteString(p)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	b.Write(signedCheckpoint)
	return b.String()
}

// proveSubtree returns the subtree hash and the subtree consistency proof for
// [start, end) of the tree over the given leaves.
func proveSubtree(t *testing.T, leaves [][]byte, start, end int64) (tlog.Hash, torchwood.SubtreeProof) {
	t.Helper()
	r := torchwood.NewHashReaderOverlay(0, nil)
	for _, leaf := range leaves {
		fatalIfErr(t, r.AppendRecordHash(tlog.RecordHash(leaf)))
	}
	hash, err := torchwood.SubtreeHash(start, end, r)
	fatalIfErr(t, err)
	proof, err := torchwood.ProveSubtree(int64(len(leaves)), start, end, r)
	fatalIfErr(t, err)
	return hash, proof
}

// subtreeRequest builds a sign-subtree request body.
func subtreeRequest(start, end int64, subtreeHash tlog.Hash, proof torchwood.SubtreeProof, signedCheckpoint string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "subtree %d %d\n", start, end)
	b.WriteString(subtreeHash.String() + "\n")
	for _, h := range proof {
		b.WriteString(h.String() + "\n")
	}
	b.WriteByte('\n')
	b.WriteString(signedCheckpoint)
	return b.String()
}

// decodeSubtreeSig decodes a sign-subtree response body, which must be a single
// base64-encoded subtree cosignature followed by a newline.
func decodeSubtreeSig(t *testing.T, body string) []byte {
	t.Helper()
	b64, ok := strings.CutSuffix(body, "\n")
	if !ok || strings.Contains(b64, "\n") {
		t.Fatalf("response is not a single line: %q", body)
	}
	sig, err := base64.StdEncoding.DecodeString(b64)
	fatalIfErr(t, err)
	return sig
}

// witnessSigLines splits an add-checkpoint response body into the witness's
// Ed25519 and ML-DSA-44 cosignature lines, identified by key hash. The
// returned lines include the trailing newline.
func witnessSigLines(t *testing.T, w *Witness, cosigs string) (ed25519Line, mldsaLine string) {
	t.Helper()
	for line := range strings.Lines(cosigs) {
		rest, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "— "+ed25519Signer(w).Verifier().Name()+" ")
		if !ok {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(rest)
		fatalIfErr(t, err)
		switch binary.BigEndian.Uint32(blob[:4]) {
		case ed25519Signer(w).Verifier().KeyHash():
			ed25519Line = line
		case mldsaSigner(w).Verifier().KeyHash():
			mldsaLine = line
		}
	}
	if ed25519Line == "" || mldsaLine == "" {
		t.Fatalf("missing witness cosignature lines in %q", cosigs)
	}
	return
}

// TestSignSubtreeRequestErrors verifies that malformed sign-subtree requests
// are rejected with 400. TestScript only sends well-formed requests.
func TestSignSubtreeRequestErrors(t *testing.T) {
	origin := "example.com/log"
	logSigner, vkey := newTestLog(t, origin)
	w := newTestWitness(t, origin, vkey)

	leaves := [][]byte{{1}, {2}, {3}, {4}, {5}}
	cp := signCheckpoint(t, logSigner, origin, leaves, "")
	code, cosigs := addCheckpoint(t, w, request(0, nil, cp))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, cosigs)
	}
	_, mldsaLine := witnessSigLines(t, w, cosigs)
	text := torchwood.Checkpoint{
		Origin: origin, Tree: tlog.Tree{N: 5, Hash: treeHash(t, leaves)},
	}.String()
	hash, proof := proveSubtree(t, leaves, 4, 5)
	good := subtreeRequest(4, 5, hash, proof, text+"\n"+mldsaLine)
	if code, body := signSubtree(t, w, good); code != http.StatusOK {
		t.Fatalf("sign-subtree: got %d, body %q", code, body)
	}

	for name, body := range map[string]string{
		"non-canonical start": strings.Replace(good, "subtree 4 5", "subtree 04 5", 1),
		"non-canonical end":   strings.Replace(good, "subtree 4 5", "subtree 4 05", 1),
		"negative start":      strings.Replace(good, "subtree 4 5", "subtree -4 5", 1),
		"missing checkpoint":  strings.TrimSuffix(good, "\n"+text+"\n"+mldsaLine),
		"missing hash":        "subtree 4 5\n\n" + text + "\n" + mldsaLine,
		"bad proof hash":      strings.Replace(good, "\n\n", "\nnot a hash\n\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if body == good {
				t.Fatal("the request is the well-formed one")
			}
			code, got := signSubtree(t, w, body)
			if code != http.StatusBadRequest || !strings.Contains(got, "invalid input") {
				t.Errorf("got %d %q, want 400 invalid input", code, got)
			}
		})
	}
}

func TestPullLogListSkipsNameCollision(t *testing.T) {
	ctx := context.Background()
	w := newTestMirrorWitness(t)

	// A log list is trusted config, but a log whose origin collides with the
	// witness's or mirror's own cosigner name would blur the boundary between
	// the signatures the log asserts and the cosignatures the witness attests.
	// PullLogList must skip such a log, and adopt the others.
	writeList := func(t *testing.T, names ...string) string {
		t.Helper()
		list := "logs/v0\n"
		for _, name := range names {
			_, vkey, err := note.GenerateKey(rand.Reader, name)
			fatalIfErr(t, err)
			list += "vkey " + vkey + "\n"
		}
		path := filepath.Join(t.TempDir(), "logs.txt")
		fatalIfErr(t, os.WriteFile(path, []byte(list), 0o600))
		return path
	}

	list := writeList(t, "example.com/witness", "example.com/other", "example.com/mirror")
	fatalIfErr(t, w.PullLogList(ctx, list, false))
	for _, name := range []string{"example.com/witness", "example.com/mirror"} {
		if _, ok := w.metaForOrigin(name); ok {
			t.Errorf("colliding origin %q was adopted into the witness config", name)
		}
	}
	if _, ok := w.metaForOrigin("example.com/other"); !ok {
		t.Error("non-colliding origin was not adopted into the witness config")
	}
}

func TestStoredLogKeys(t *testing.T) {
	ctx := context.Background()
	w := newTestMirrorWitness(t)
	_, vkey, err := note.GenerateKey(rand.Reader, "example.com/ca")
	fatalIfErr(t, err)
	addTestLogs(t, w,
		Log{Origin: "example.com/ca/1", VKey: vkey},
		Log{Origin: "example.com/ca/2", VKey: vkey})

	// The key is stored once, and the config only has its hash.
	config, err := w.c.Lock.Fetch(ctx, backendKeyForConfig(w.c))
	fatalIfErr(t, err)
	if strings.Contains(string(config.Bytes()), vkey) {
		t.Errorf("stored config includes the vkey: %s", config.Bytes())
	}
	hash := sha256.Sum256([]byte(vkey))
	if !strings.Contains(string(config.Bytes()), hex.EncodeToString(hash[:])) {
		t.Errorf("stored config doesn't include the vkey hash: %s", config.Bytes())
	}
	key, err := w.c.Lock.Fetch(ctx, backendKeyForLogKey(w.c, hash))
	fatalIfErr(t, err)
	if string(key.Bytes()) != vkey {
		t.Errorf("stored key is %q, want %q", key.Bytes(), vkey)
	}

	w, err = NewWitness(ctx, restartConfig(t, w.c))
	fatalIfErr(t, err)
	for _, origin := range []string{"example.com/ca/1", "example.com/ca/2"} {
		l, ok := w.metaForOrigin(origin)
		if !ok || len(l.Verifiers) != 1 || l.Verifiers[0].vkey != vkey {
			t.Errorf("log %q was not loaded with its key", origin)
		}
	}

	// A stored key that doesn't match its hash is not used.
	_, otherKey, err := note.GenerateKey(rand.Reader, "example.com/ca")
	fatalIfErr(t, err)
	_, err = w.c.Lock.Replace(ctx, key, []byte(otherKey))
	fatalIfErr(t, err)
	if _, err := NewWitness(ctx, restartConfig(t, w.c)); err == nil {
		t.Error("NewWitness loaded a key that doesn't match its hash")
	}
}

func testLogHandler(t testing.TB) slog.Handler {
	return slog.NewTextHandler(writerFunc(func(p []byte) (n int, err error) {
		t.Logf("%s", p)
		return len(p), nil
	}), &slog.HandlerOptions{
		AddSource: true,
		Level:     slog.LevelDebug,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == slog.SourceKey {
				src := a.Value.Any().(*slog.Source)
				a.Value = slog.StringValue(fmt.Sprintf("%s:%d", filepath.Base(src.File), src.Line))
			}
			return a
		},
	})
}

type writerFunc func(p []byte) (n int, err error)

func (f writerFunc) Write(p []byte) (n int, err error) {
	return f(p)
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	fatalIfErr(t, err)
	return b
}

func fatalIfErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
