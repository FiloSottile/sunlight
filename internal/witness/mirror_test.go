package witness

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// newTestMirrorWitness returns a Witness named example.com/witness with a
// mirror named example.com/mirror, already configured to mirror the given
// logs with empty stored checkpoints.
func newTestMirrorWitness(t *testing.T, logs ...*testMirrorLog) *Witness {
	t.Helper()
	ctx := context.Background()
	config := newTestConfig(t, true)
	// Check the serving invariant every time a mirror checkpoint is stored,
	// including by witnesses restarted with restartWitness.
	mirrorKeys := make(map[[sha256.Size]byte]string)
	for _, l := range logs {
		mirrorKeys[backendKeyForMirrorCheckpoint(config, l.origin)] = l.origin
	}
	config.Lock = &mirrorCommitCheckingLock{LockBackend: config.Lock, t: t,
		backend: config.Backend, mirrorKeys: mirrorKeys}
	w, err := NewWitness(ctx, config)
	fatalIfErr(t, err)
	for _, l := range logs {
		addTestLogs(t, w, Log{Origin: l.origin, VKey: l.vkey, Mirror: true})
	}
	return w
}

// mirrorCommitCheckingLock wraps the test LockBackend to check, every time a
// mirror checkpoint is saved, that it carries only log signatures and that its
// tree is already fully servable from the data backend.
type mirrorCommitCheckingLock struct {
	ctlog.LockBackend
	t          *testing.T
	backend    ctlog.Backend
	mirrorKeys map[[sha256.Size]byte]string
}

func (l *mirrorCommitCheckingLock) Replace(ctx context.Context, old ctlog.LockedCheckpoint, new []byte) (ctlog.LockedCheckpoint, error) {
	if origin, ok := l.mirrorKeys[old.(*memCheckpoint).logID]; ok {
		text, sigs, found := bytes.Cut(new, []byte("\n\n"))
		if !found {
			l.t.Errorf("mirror checkpoint for %s being persisted is not a note:\n%s", origin, new)
		} else if c, err := torchwood.ParseCheckpoint(string(text) + "\n"); err != nil {
			l.t.Errorf("mirror checkpoint for %s being persisted does not parse: %v", origin, err)
		} else if c.Origin != origin {
			l.t.Errorf("mirror checkpoint being persisted has origin %q, want %q", c.Origin, origin)
		} else {
			checkStoredCheckpointSigNames(l.t, origin, string(sigs))
			checkMirrorTilesAvailable(l.t, l.backend, origin, c.N)
		}
	}
	return l.LockBackend.Replace(ctx, old, new)
}

// checkStoredCheckpointSigNames checks that a stored checkpoint only carries
// log signatures and no witness or mirror cosignatures.
func checkStoredCheckpointSigNames(t *testing.T, origin, sigs string) {
	t.Helper()
	var logSigs int
	for line := range strings.Lines(sigs) {
		rest, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "— ")
		if !ok {
			t.Errorf("malformed stored checkpoint signature line %q", line)
			continue
		}
		if name, _, _ := strings.Cut(rest, " "); name != origin {
			t.Errorf("stored checkpoint has signature from %q, want only %q", name, origin)
			continue
		}
		logSigs++
	}
	if logSigs == 0 {
		t.Errorf("stored checkpoint is missing the log signature")
	}
}

// checkMirrorTilesAvailable checks the tlog-tiles serving invariant of the
// mirror copy of a log at the given tree size: every hash and data tile
// implied by the size must be fetchable, either at its exact width or, for
// partial tiles, as the corresponding full tile that clients fall back to.
//
// A mirror checkpoint must never be signed for a tree that is not fully
// servable.
func checkMirrorTilesAvailable(t *testing.T, b ctlog.Backend, origin string, size int64) {
	t.Helper()
	ctx := context.Background()
	prefix := "mirror/" + OriginHash(origin) + "/"
	fetch := func(tile tlog.Tile) error {
		_, err := b.Fetch(ctx, prefix+torchwood.TilePath(tile))
		if err != nil && tile.W < 256 {
			tile.W = 256
			_, err = b.Fetch(ctx, prefix+torchwood.TilePath(tile))
		}
		return err
	}
	for _, tile := range tlog.NewTiles(torchwood.TileHeight, 0, size) {
		if err := fetch(tile); err != nil {
			t.Errorf("mirror checkpoint signed at size %d without hash tile %v: %v", size, tile, err)
		}
	}
	for i := int64(0); i*256 < size; i++ {
		tile := tlog.Tile{H: torchwood.TileHeight, L: -1, N: i, W: int(min(256, size-i*256))}
		if err := fetch(tile); err != nil {
			t.Errorf("mirror checkpoint signed at size %d without data tile %v: %v", size, tile, err)
		}
	}
}

// testMirrorLog is an in-memory tlog with a note signing key.
type testMirrorLog struct {
	origin  string
	signer  note.Signer
	vkey    string
	tree    *torchwood.HashReaderOverlay
	entries [][]byte
}

func newTestMirrorLog(t *testing.T, origin string) *testMirrorLog {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	fatalIfErr(t, err)
	signer, err := note.NewSigner(skey)
	fatalIfErr(t, err)
	return &testMirrorLog{
		origin: origin, signer: signer, vkey: vkey,
		tree: torchwood.NewHashReaderOverlay(0, nil),
	}
}

func (l *testMirrorLog) grow(t *testing.T, n int) {
	t.Helper()
	for range n {
		e := fmt.Appendf(nil, "this is entry %d of %s", len(l.entries), l.origin)
		l.entries = append(l.entries, e)
		fatalIfErr(t, l.tree.AppendRecordHash(tlog.RecordHash(e)))
	}
}

func (l *testMirrorLog) treeHash(t *testing.T, size int64) tlog.Hash {
	t.Helper()
	h, err := tlog.TreeHash(size, l.tree)
	fatalIfErr(t, err)
	return h
}

func (l *testMirrorLog) checkpoint(t *testing.T, size int64) string {
	t.Helper()
	n, err := note.Sign(&note.Note{Text: torchwood.Checkpoint{
		Origin: l.origin, Tree: tlog.Tree{N: size, Hash: l.treeHash(t, size)},
	}.String()}, l.signer)
	fatalIfErr(t, err)
	return string(n)
}

// addCheckpointBody builds an add-checkpoint request body proving consistency
// from oldSize to newSize.
func (l *testMirrorLog) addCheckpointBody(t *testing.T, oldSize, newSize int64) string {
	t.Helper()
	body := fmt.Sprintf("old %d\n", oldSize)
	if oldSize > 0 {
		proof, err := tlog.ProveTree(newSize, oldSize, l.tree)
		fatalIfErr(t, err)
		for _, h := range proof {
			body += h.String() + "\n"
		}
	}
	return body + "\n" + l.checkpoint(t, newSize)
}

// addEntriesBody builds an add-entries request body for [start, end) with the
// canonical package sequence, proving against the tree at size treeSize. If
// maxPackages is greater than zero, only the first maxPackages packages are
// included, as a deliberate prefix upload.
func (l *testMirrorLog) addEntriesBody(t *testing.T, start, end, treeSize int64, ticket []byte, maxPackages int) []byte {
	t.Helper()
	if len(l.origin) == 0 || len(l.origin) > 255 {
		t.Fatalf("invalid origin length: %d", len(l.origin))
	}
	var b []byte
	b = append(b, byte(len(l.origin)))
	b = append(b, l.origin...)
	b = binary.BigEndian.AppendUint64(b, uint64(start))
	b = binary.BigEndian.AppendUint64(b, uint64(end))
	b = binary.BigEndian.AppendUint16(b, uint16(len(ticket)))
	b = append(b, ticket...)
	if start == end {
		return b
	}
	roundedStart := start - start%256
	roundedEnd := (end + 255) / 256 * 256
	numPackages := (roundedEnd - roundedStart) / 256
	if maxPackages > 0 {
		numPackages = min(numPackages, int64(maxPackages))
	}
	for i := range numPackages {
		ts := roundedStart + i*256
		ps := max(start, ts)
		pe := min(end, ts+256)
		for _, e := range l.entries[ps:pe] {
			b = binary.BigEndian.AppendUint16(b, uint16(len(e)))
			b = append(b, e...)
		}
		proof, err := torchwood.ProveSubtree(treeSize, ts, pe, l.tree)
		fatalIfErr(t, err)
		b = append(b, byte(len(proof)))
		for _, h := range proof {
			b = append(b, h[:]...)
		}
	}
	return b
}

func postAddEntries(t *testing.T, w *Witness, body []byte) (int, string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/add-entries", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	rec := httptest.NewRecorder()
	w.Handler().ServeHTTP(rec, req)
	checkAddEntriesResponse(t, rec)
	return rec.Code, rec.Body.String()
}

// checkAddEntriesResponse asserts invariants of every add-entries response:
// the Accept-Encoding header advertising compression support, the mirror-info
// content type on "409 Conflict" and "202 Accepted" responses, and that "200
// OK" responses consist only of mirror cosignature lines, never the witness's
// own cosignatures or anything else.
func checkAddEntriesResponse(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Accept-Encoding"); !strings.Contains(got, "gzip") {
		t.Errorf("add-entries response Accept-Encoding %q does not include gzip", got)
	}
	if rec.Code == http.StatusConflict || rec.Code == http.StatusAccepted {
		if got := rec.Header().Get("Content-Type"); got != "text/x.tlog.mirror-info" {
			t.Errorf("mirror-info response has Content-Type %q", got)
		}
	}
	if rec.Code == http.StatusOK {
		for line := range strings.Lines(rec.Body.String()) {
			if !strings.HasPrefix(line, "— example.com/mirror ") {
				t.Errorf("unexpected line in add-entries success response: %q", line)
			}
		}
	}
}

// parseMirrorInfo parses the three lines of a text/x.tlog.mirror-info response
// body, as returned with "409 Conflict" and "202 Accepted" responses.
func parseMirrorInfo(t *testing.T, body string) (pending, next int64, ticket []byte) {
	t.Helper()
	lines := strings.Split(body, "\n")
	if len(lines) != 4 || lines[3] != "" {
		t.Fatalf("malformed mirror-info body %q", body)
	}
	pending, err := strconv.ParseInt(lines[0], 10, 64)
	fatalIfErr(t, err)
	next, err = strconv.ParseInt(lines[1], 10, 64)
	fatalIfErr(t, err)
	ticket, err = base64.StdEncoding.DecodeString(lines[2])
	fatalIfErr(t, err)
	// A next entry ahead of the pending size would have the client retry with
	// upload_start greater than upload_end.
	if next > pending {
		t.Errorf("mirror-info next entry %d is ahead of the pending size %d", next, pending)
	}
	return pending, next, ticket
}

// checkMirrorInfo asserts that an empty add-entries request returns 409 with
// the expected pending checkpoint size and next entry.
func checkMirrorInfo(t *testing.T, w *Witness, log *testMirrorLog, wantPending, wantNext int64) {
	t.Helper()
	code, body := postAddEntries(t, w, log.addEntriesBody(t, 0, 0, 0, nil, 0))
	if code != http.StatusConflict {
		t.Fatalf("add-entries [0, 0): got %d, want 409 (body %q)", code, body)
	}
	pending, next, _ := parseMirrorInfo(t, body)
	if pending != wantPending || next != wantNext {
		t.Fatalf("got pending %d and next %d, want %d and %d", pending, next, wantPending, wantNext)
	}
}

// checkMirrorSigs verifies that body, a successful add-entries response,
// consists only of mirror cosignature lines, and that they verify over the
// log's checkpoint at the given tree size.
func checkMirrorSigs(t *testing.T, w *Witness, log *testMirrorLog, size int64, body string) {
	t.Helper()
	if body == "" {
		t.Fatal("empty add-entries success response body")
	}
	var lines int
	for line := range strings.Lines(body) {
		if !strings.HasPrefix(line, "— example.com/mirror ") {
			t.Errorf("unexpected line in add-entries response: %q", line)
		}
		lines++
	}
	text := torchwood.Checkpoint{
		Origin: log.origin, Tree: tlog.Tree{N: size, Hash: log.treeHash(t, size)},
	}.String()
	n, err := note.Open([]byte(text+"\n"+body), note.VerifierList(mirrorSigner(w).Verifier()))
	if err != nil {
		t.Errorf("mirror cosignature does not verify over the checkpoint at size %d: %v\nbody: %q", size, err, body)
	} else if len(n.Sigs) != lines {
		// Every line must be a verified signature: note.Open succeeds even if
		// some signatures are from unknown keys, as long as one verifies.
		t.Errorf("%d signature lines, but %d verified mirror cosignatures\nbody: %q", lines, len(n.Sigs), body)
	}
}

// checkMirrorTree checks the mirror's public state for the log against the
// source: the mirror checkpoint carries the log's signature and the mirror's
// cosignature over the tree of the given size, and the hash and data tiles
// match the log's. A partial tile may be missing if it was superseded by a
// full tile, which clients are expected to use instead.
func checkMirrorTree(t *testing.T, w *Witness, log *testMirrorLog, size int64) {
	t.Helper()
	checkMirrorTreeFrom(t, w, log, size, 0)
}

// checkMirrorTreeFrom is like checkMirrorTree, for a mirror that started at
// minIndex. Per c2sp.org/tlog-tiles, the tiles that end at or before the
// minimum index may be missing.
func checkMirrorTreeFrom(t *testing.T, w *Witness, log *testMirrorLog, size, minIndex int64) {
	t.Helper()
	ctx := context.Background()
	prefix := "mirror/" + OriginHash(log.origin) + "/"

	checkpoint, err := w.c.Backend.Fetch(ctx, prefix+"checkpoint")
	fatalIfErr(t, err)
	logVerifier, err := note.NewVerifier(log.vkey)
	fatalIfErr(t, err)
	n, err := note.Open(checkpoint, note.VerifierList(logVerifier, mirrorSigner(w).Verifier()))
	if err != nil {
		t.Fatalf("can't open mirror checkpoint: %v\n%s", err, checkpoint)
	}
	var logSig, mirrorSig bool
	for _, sig := range n.Sigs {
		switch sig.Hash {
		case logVerifier.KeyHash():
			logSig = true
		case mirrorSigner(w).Verifier().KeyHash():
			mirrorSig = true
		}
	}
	if !logSig {
		t.Errorf("mirror checkpoint is missing the log signature:\n%s", checkpoint)
	}
	if !mirrorSig {
		t.Errorf("mirror checkpoint is missing the mirror cosignature:\n%s", checkpoint)
	}
	// Any signature not from the log or the mirror keys, such as the witness's
	// own cosignatures on the pending checkpoint, ends up in UnverifiedSigs.
	for _, sig := range n.UnverifiedSigs {
		t.Errorf("mirror checkpoint has unexpected signature from %q:\n%s", sig.Name, checkpoint)
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	fatalIfErr(t, err)
	if c.N != size || c.Hash != log.treeHash(t, size) {
		t.Errorf("mirror checkpoint does not match the log at size %d:\n%s", size, checkpoint)
	}

	fetchTile := func(tile tlog.Tile) []byte {
		t.Helper()
		data, err := w.c.Backend.Fetch(ctx, prefix+torchwood.TilePath(tile))
		if err != nil && tile.W < 256 {
			tile.W = 256
			data, err = w.c.Backend.Fetch(ctx, prefix+torchwood.TilePath(tile))
		}
		if err != nil {
			t.Fatalf("missing tile %v: %v", tile, err)
		}
		return data
	}

	for _, tile := range tlog.NewTiles(torchwood.TileHeight, 0, size) {
		if end := (tile.N + 1) << (torchwood.TileHeight * (tile.L + 1)); end <= minIndex {
			continue
		}
		want, err := tlog.ReadTileData(tile, log.tree)
		fatalIfErr(t, err)
		data := fetchTile(tile)
		if len(data) < len(want) || !bytes.Equal(data[:len(want)], want) {
			t.Errorf("hash tile %v does not match the log", tile)
		}
	}

	for i := minIndex / 256; i*256 < size; i++ {
		tile := tlog.Tile{H: torchwood.TileHeight, L: -1, N: i, W: int(min(256, size-i*256))}
		gz, err := gzip.NewReader(bytes.NewReader(fetchTile(tile)))
		fatalIfErr(t, err)
		data, err := io.ReadAll(gz)
		fatalIfErr(t, err)
		for j := range int64(tile.W) {
			var entry []byte
			entry, data, err = torchwood.ReadTileEntry(data)
			fatalIfErr(t, err)
			if !bytes.Equal(entry, log.entries[i*256+j]) {
				t.Errorf("entry %d in data tile %d does not match the log", i*256+j, i)
			}
		}
	}
}

// TestMirrorOriginLength exercises both ends of the uint8 origin length range,
// including a multi-byte origin to check that the length counts bytes.
func TestMirrorOriginLength(t *testing.T) {
	for _, origin := range []string{"a", strings.Repeat("a", 255), strings.Repeat("é", 127) + "a"} {
		t.Run(origin, func(t *testing.T) {
			log := newTestMirrorLog(t, origin)
			w := newTestMirrorWitness(t, log)
			log.grow(t, 1)
			code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 1))
			if code != http.StatusOK {
				t.Fatalf("add-checkpoint: got %d, body %q", code, body)
			}
			request := log.addEntriesBody(t, 0, 1, 1, nil, 0)
			if request[0] != byte(len(origin)) || string(request[1:1+len(origin)]) != origin {
				t.Fatal("origin is not encoded with a uint8 length prefix")
			}
			code, body = postAddEntries(t, w, request)
			if code != http.StatusOK {
				t.Fatalf("add-entries: got %d, body %q", code, body)
			}
			checkMirrorSigs(t, w, log, 1, body)
			checkMirrorTree(t, w, log, 1)
		})
	}
}

// onlySignatureFrom returns signed with all signatures removed except the one
// from s, which must be present.
func onlySignatureFrom(t *testing.T, signed string, s *torchwood.CosignatureSigner) string {
	t.Helper()
	text, sigs, ok := strings.Cut(signed, "\n\n")
	if !ok {
		t.Fatalf("malformed note: %q", signed)
	}
	var out string
	for line := range strings.Lines(sigs) {
		b64, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "— "+s.Name()+" ")
		if !ok {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(b64)
		fatalIfErr(t, err)
		if binary.BigEndian.Uint32(blob[:4]) == s.KeyHash() {
			out = text + "\n\n" + line
		}
	}
	if out == "" {
		t.Fatalf("no signature from %q in %q", s.Name(), signed)
	}
	return out
}

// TestMirrorAddEntriesRequestErrors exercises malformed add-entries requests,
// which are rejected before any entry package is processed.
func TestMirrorAddEntriesRequestErrors(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	w := newTestMirrorWitness(t, log)
	log.grow(t, 600)
	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 600))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}
	valid := log.addEntriesBody(t, 0, 600, 600, nil, 0)
	headerLen := 1 + len(log.origin) + 8 + 8 + 2

	// header builds an add-entries request header with arbitrary values.
	header := func(origin string, start, end uint64, ticket []byte) []byte {
		var b []byte
		b = append(b, byte(len(origin)))
		b = append(b, origin...)
		b = binary.BigEndian.AppendUint64(b, start)
		b = binary.BigEndian.AppendUint64(b, end)
		b = binary.BigEndian.AppendUint16(b, uint16(len(ticket)))
		b = append(b, ticket...)
		return b
	}

	t.Run("wrong content type", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/add-entries", bytes.NewReader(valid))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		w.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("got %d, want 415 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("invalid gzip", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/add-entries", bytes.NewReader(valid))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		w.Handler().ServeHTTP(rec, req)
		checkAddEntriesResponse(t, rec)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("got %d, want 400 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("truncated header", func(t *testing.T) {
		for cut := range headerLen {
			code, body := postAddEntries(t, w, valid[:cut])
			if code != http.StatusBadRequest {
				t.Errorf("cut at %d: got %d, want 400 (body %q)", cut, code, body)
			}
		}
	})

	t.Run("missing declared ticket", func(t *testing.T) {
		b := header(log.origin, 0, 600, []byte("ticket"))
		code, body := postAddEntries(t, w, b[:len(b)-3])
		if code != http.StatusBadRequest {
			t.Errorf("got %d, want 400 (body %q)", code, body)
		}
	})

	t.Run("uint16 origin length", func(t *testing.T) {
		// The old wire format starts with a zero byte for origins up to 255
		// bytes, which must now be rejected as an empty origin.
		code, body := postAddEntries(t, w, append([]byte{0}, valid...))
		if code != http.StatusBadRequest {
			t.Errorf("got %d, want 400 (body %q)", code, body)
		}
	})

	t.Run("empty origin", func(t *testing.T) {
		code, body := postAddEntries(t, w, header("", 0, 600, nil))
		if code != http.StatusBadRequest {
			t.Errorf("got %d, want 400 (body %q)", code, body)
		}
	})

	t.Run("end before start", func(t *testing.T) {
		code, body := postAddEntries(t, w, header(log.origin, 600, 300, nil))
		if code != http.StatusBadRequest {
			t.Errorf("got %d, want 400 (body %q)", code, body)
		}
	})

	t.Run("start overflows int64", func(t *testing.T) {
		code, body := postAddEntries(t, w, header(log.origin, 1<<63, 1<<63, nil))
		if code != http.StatusBadRequest {
			t.Errorf("got %d, want 400 (body %q)", code, body)
		}
	})

	t.Run("end overflows int64", func(t *testing.T) {
		code, body := postAddEntries(t, w, header(log.origin, 0, 1<<63, nil))
		if code != http.StatusBadRequest {
			t.Errorf("got %d, want 400 (body %q)", code, body)
		}
	})

	t.Run("too many proof hashes", func(t *testing.T) {
		proof, err := torchwood.ProveSubtree(600, 0, 256, log.tree)
		fatalIfErr(t, err)
		b := log.addEntriesBody(t, 0, 600, 600, nil, 1)
		b = b[:len(b)-len(proof)*32-1]
		b = append(b, 64) // num_hashes over the limit of 63
		code, body := postAddEntries(t, w, b)
		if code != http.StatusBadRequest {
			t.Errorf("got %d, want 400 (body %q)", code, body)
		}
	})

	// None of the malformed requests saved any state, and a valid upload
	// still works.
	code, body = postAddEntries(t, w, valid)
	if code != http.StatusOK {
		t.Fatalf("add-entries [0, 600): got %d, body %q", code, body)
	}
	checkMirrorSigs(t, w, log, 600, body)
	checkMirrorTree(t, w, log, 600)
}

// TestMirrorAddEntriesDeadline exercises a client stalling mid-request under
// the server-wide timeouts of cmd/sunlight, which are tuned for small bodies
// and must be overridden by the add-entries handler: the request is processed
// as truncated when the add-entries read deadline expires, not when the
// server-wide timeouts would have fired, and the response must still be
// delivered after the read deadline.
func TestMirrorAddEntriesDeadline(t *testing.T) {
	setup := func(t *testing.T) (*Witness, *testMirrorLog) {
		log := newTestMirrorLog(t, "example.com/testlog")
		w := newTestMirrorWitness(t, log)
		log.grow(t, 600)
		code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 600))
		if code != http.StatusOK {
			t.Fatalf("add-checkpoint: got %d, body %q", code, body)
		}
		return w, log
	}

	// A client that stalls before completing the first package gets a
	// "400 Bad Request" once the read deadline expires.
	t.Run("FirstPackage", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w, log := setup(t)
			full := log.addEntriesBody(t, 0, 600, 600, nil, 0)
			headerLen := 1 + len(log.origin) + 8 + 8 + 2
			resp := stallAddEntries(t, w, len(full), full[:headerLen+10])
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("got %d, want 400", resp.StatusCode)
			}
		})
	})

	// A client that stalls after the first package gets a "202 Accepted"
	// with its progress once the read deadline expires.
	t.Run("SecondPackage", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w, log := setup(t)
			full := log.addEntriesBody(t, 0, 600, 600, nil, 0)
			prefix := log.addEntriesBody(t, 0, 600, 600, nil, 1)
			resp := stallAddEntries(t, w, len(full), prefix)
			if resp.StatusCode != http.StatusAccepted {
				t.Errorf("got %d, want 202 (%v)", resp.StatusCode, resp.Header)
			}
			if got := resp.Header.Get("Content-Type"); got != "text/x.tlog.mirror-info" {
				t.Errorf("got Content-Type %q, want text/x.tlog.mirror-info", got)
			}
			body, err := io.ReadAll(resp.Body)
			fatalIfErr(t, err)
			pending, next, _ := parseMirrorInfo(t, string(body))
			if pending != 600 || next != 256 {
				t.Errorf("got pending %d and next %d, want 600 and 256", pending, next)
			}
		})
	})
}

// stallAddEntries serves a single add-entries request over an in-memory
// connection with the server-wide timeouts of cmd/sunlight, sending only a
// prefix of a request body of declared full length, and then stalling like a
// silent client. It returns the response, which the server must produce
// exactly when the add-entries read deadline expires.
//
// It must be called within a synctest bubble.
func stallAddEntries(t *testing.T, w *Witness, fullLen int, prefix []byte) *http.Response {
	t.Helper()
	srvConn, cliConn := net.Pipe()
	t.Cleanup(func() { cliConn.Close() })
	srv := &http.Server{
		Handler:      w.Handler(),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 15 * time.Second,
	}
	go srv.Serve(newOneConnListener(srvConn))
	// The handler closes the request body early, so after responding the
	// server goroutine sleeps for the RST avoidance delay before closing the
	// connection. Shutdown waits for it, so it doesn't outlive the bubble.
	t.Cleanup(func() { srv.Shutdown(context.Background()) })

	start := time.Now()
	head := fmt.Sprintf("POST /add-entries HTTP/1.1\r\nHost: witness.example\r\n"+
		"Content-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", fullLen)
	if _, err := cliConn.Write([]byte(head)); err != nil {
		t.Fatal(err)
	}
	if _, err := cliConn.Write(prefix); err != nil {
		t.Fatal(err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(cliConn), nil)
	if err != nil {
		t.Fatalf("reading response after %v: %v", time.Since(start), err)
	}
	if elapsed := time.Since(start); elapsed != addEntriesTimeout {
		t.Errorf("response arrived after %v, want %v", elapsed, addEntriesTimeout)
	}
	return resp
}

// oneConnListener is a net.Listener that yields a single connection, and then
// blocks until it is closed.
type oneConnListener struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	ch := make(chan net.Conn, 1)
	ch <- c
	return &oneConnListener{addr: c.LocalAddr(), ch: ch, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.addr }
