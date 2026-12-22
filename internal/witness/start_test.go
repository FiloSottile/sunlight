package witness

import (
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// testLogServer serves a testMirrorLog with the c2sp.org/tlog-tiles read API.
type testLogServer struct {
	t   *testing.T
	log *testMirrorLog
	url string

	mu       sync.Mutex
	size     int64    // of the served checkpoint
	requests []string // paths
	corrupt  string   // path of a tile to serve with a wrong hash
}

func serveTestLog(t *testing.T, log *testMirrorLog, size int64) *testLogServer {
	t.Helper()
	s := &testLogServer{t: t, log: log, size: size}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

func (s *testLogServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/")
	s.requests = append(s.requests, path)
	if path == "checkpoint" {
		w.Write([]byte(s.log.checkpoint(s.t, s.size)))
		return
	}
	tile, err := torchwood.ParseTilePath(path)
	if err != nil || tile.L < 0 {
		http.NotFound(w, r)
		return
	}
	// The log keeps the partial tiles of its past sizes, until the full tile
	// is available.
	width := min(s.size>>(torchwood.TileHeight*tile.L)-tile.N*256, 256)
	if int64(tile.W) > width || tile.W < 256 && width == 256 {
		http.NotFound(w, r)
		return
	}
	data, err := tlog.ReadTileData(tile, s.log.tree)
	if err != nil {
		s.t.Error(err)
	}
	if path == s.corrupt {
		data[0] ^= 1
	}
	w.Write(data)
}

func (s *testLogServer) set(size int64, corrupt string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.size, s.corrupt = size, corrupt
}

// takeRequests returns the paths requested since the last call.
func (s *testLogServer) takeRequests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	requests := s.requests
	s.requests = nil
	return requests
}

// checkMirrorInfo checks that an empty add-entries request gets a conflict
// with the given pending checkpoint size and next entry.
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

// checkNotStarted checks that add-entries requests are refused.
func checkNotStarted(t *testing.T, w *Witness, log *testMirrorLog) {
	t.Helper()
	code, body := postAddEntries(t, w, log.addEntriesBody(t, 0, 0, 0, nil, 0))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("add-entries [0, 0): got %d, want 503 (body %q)", code, body)
	}
}

func TestMirrorMinIndex(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	log.grow(t, 70000)
	srv := serveTestLog(t, log, 70000)
	w := newTestMirrorWitness(t)

	// The mirror starts at the tile boundary before the minimum index. It
	// fetches the checkpoint of the log, which becomes the pending
	// checkpoint, and the tiles of the tree of size 65792 above level 0.
	const minIndex, start = 66000, 257 * 256
	mirrorLog := Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: minIndex, Prefix: srv.url}
	addTestLogs(t, w, mirrorLog)
	checkMirrorInfo(t, w, log, 70000, start)
	if got := srv.takeRequests(); !slices.Contains(got, "checkpoint") ||
		!slices.Contains(got, "tile/1/001.p/17") || !slices.Contains(got, "tile/2/000.p/1") {
		t.Errorf("got requests %q", got)
	}
	for _, tile := range []tlog.Tile{{H: 8, L: 1, N: 1, W: 1}, {H: 8, L: 2, N: 0, W: 1}} {
		data, err := w.c.Backend.Fetch(t.Context(), "mirror/"+OriginHash(log.origin)+"/"+torchwood.TilePath(tile))
		fatalIfErr(t, err)
		want, err := tlog.ReadTileData(tile, log.tree)
		fatalIfErr(t, err)
		if string(data) != string(want) {
			t.Errorf("stored tile %v does not match the log", tile)
		}
	}

	// Adding the log again does nothing.
	addTestLogs(t, w, mirrorLog)
	if got := srv.takeRequests(); len(got) != 0 {
		t.Errorf("got requests %q after the mirror started", got)
	}

	code, body := postAddEntries(t, w, log.addEntriesBody(t, start, 70000, 70000, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [%d, 70000): got %d, body %q", start, code, body)
	}
	checkMirrorSigs(t, w, log, 70000, body)
	checkMirrorTreeFrom(t, w, log, 70000, start)

	// The log grows past the end of the level 1 tile the mirror started in,
	// so the mirror completes a tile with hashes from before the start.
	log.grow(t, 70000)
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 70000, 140000))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 70000, 140000, 140000, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [70000, 140000): got %d, body %q", code, body)
	}
	checkMirrorSigs(t, w, log, 140000, body)
	checkMirrorTreeFrom(t, w, log, 140000, start)

	// After a restart, the next entry is the size of the mirror checkpoint,
	// and the minimum index doesn't matter anymore.
	w, err := NewWitness(t.Context(), restartConfig(t, w.c))
	fatalIfErr(t, err)
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 140000, 140000))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint for the head: got %d, body %q", code, body)
	}
	checkMirrorInfo(t, w, log, 140000, 140000)
	addTestLogs(t, w, mirrorLog)
	checkMirrorInfo(t, w, log, 140000, 140000)
	if got := srv.takeRequests(); len(got) != 0 {
		t.Errorf("got requests %q for a log with a mirror checkpoint", got)
	}
}

// TestMirrorMinIndexRestart restarts the witness before the first mirror
// checkpoint. The mirror is not ready until the log is added again.
func TestMirrorMinIndexRestart(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	log.grow(t, 70000)
	srv := serveTestLog(t, log, 70000)
	w := newTestMirrorWitness(t)
	const start = 257 * 256
	mirrorLog := Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: 66000, Prefix: srv.url}
	addTestLogs(t, w, mirrorLog)
	code, body := postAddEntries(t, w, log.addEntriesBody(t, start, 70000, 70000, nil, 3))
	if code != http.StatusAccepted {
		t.Fatalf("add-entries [%d, 70000): got %d, want 202 (body %q)", start, code, body)
	}
	srv.takeRequests()

	w, err := NewWitness(t.Context(), restartConfig(t, w.c))
	fatalIfErr(t, err)
	code, body = postAddEntries(t, w, log.addEntriesBody(t, start+3*256, 70000, 70000, nil, 0))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("add-entries before the log is added again: got %d, want 503 (body %q)", code, body)
	}

	// The view already has a head, so only the tiles are fetched.
	addTestLogs(t, w, mirrorLog)
	if got := srv.takeRequests(); len(got) == 0 || slices.Contains(got, "checkpoint") {
		t.Errorf("got requests %q", got)
	}
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 70000, 70000))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint for the head: got %d, body %q", code, body)
	}
	checkMirrorInfo(t, w, log, 70000, start)
	code, body = postAddEntries(t, w, log.addEntriesBody(t, start, 70000, 70000, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [%d, 70000): got %d, body %q", start, code, body)
	}
	checkMirrorSigs(t, w, log, 70000, body)
	checkMirrorTreeFrom(t, w, log, 70000, start)
}

// TestMirrorMinIndexPending starts a mirror from a checkpoint that the log
// submitted, which is older than the tree the log serves.
func TestMirrorMinIndexPending(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	log.grow(t, 140000)
	srv := serveTestLog(t, log, 140000)
	w := newTestMirrorWitness(t)
	addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey})
	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 1000))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}

	// The head of the view is from before the minimum index, so the mirror
	// can't start from it.
	const minIndex, start = 66000, 257 * 256
	mirrorLog := Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: minIndex, Prefix: srv.url}
	addTestLogs(t, w, mirrorLog)
	checkNotStarted(t, w, log)
	if got := srv.takeRequests(); len(got) != 0 {
		t.Errorf("got requests %q", got)
	}

	// The log submits a newer checkpoint. The partial tiles of its size are
	// not available anymore, and the mirror fetches the full tiles.
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 1000, 70000))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}
	addTestLogs(t, w, mirrorLog)
	checkMirrorInfo(t, w, log, 70000, start)
	if got := srv.takeRequests(); slices.Contains(got, "checkpoint") || !slices.Contains(got, "tile/1/001") {
		t.Errorf("got requests %q", got)
	}
	code, body = postAddEntries(t, w, log.addEntriesBody(t, start, 70000, 70000, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [%d, 70000): got %d, body %q", start, code, body)
	}
	checkMirrorSigs(t, w, log, 70000, body)
	checkMirrorTreeFrom(t, w, log, 70000, start)
}

// TestMirrorMinIndexWholeLog starts a mirror at the size of a log that can be
// pruned in full.
func TestMirrorMinIndexWholeLog(t *testing.T) {
	for _, size := range []int64{0, 100, 256, 70000} {
		log := newTestMirrorLog(t, "example.com/testlog")
		log.grow(t, int(size))
		srv := serveTestLog(t, log, size)
		w := newTestMirrorWitness(t)
		addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: math.MaxInt64, Prefix: srv.url})
		start := size - size%256
		if size != 0 {
			checkMirrorInfo(t, w, log, size, start)
		}
		code, body := postAddEntries(t, w, log.addEntriesBody(t, start, size, size, nil, 0))
		if code != http.StatusOK {
			t.Fatalf("add-entries [%d, %d): got %d, body %q", start, size, code, body)
		}
		checkMirrorSigs(t, w, log, size, body)
		checkMirrorTreeFrom(t, w, log, size, start)
	}
}

// TestMirrorMinIndexErrors checks that the mirror doesn't start from a log it
// can't read or check, and that it starts once the log is fixed.
func TestMirrorMinIndexErrors(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	log.grow(t, 70000)
	other := newTestMirrorLog(t, "example.com/otherlog")
	other.grow(t, 70000)
	impostor := newTestMirrorLog(t, "example.com/testlog")
	impostor.grow(t, 70000)

	for name, tt := range map[string]struct {
		served  *testMirrorLog
		size    int64
		corrupt string
	}{
		"no log":           {served: log, size: -1},
		"other origin":     {served: other, size: 70000},
		"other key":        {served: impostor, size: 70000},
		"small checkpoint": {served: log, size: 1000},
		"wrong tile":       {served: log, size: 70000, corrupt: "tile/1/001.p/17"},
		"wrong edge tile":  {served: log, size: 70000, corrupt: "tile/0/273.p/112"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := serveTestLog(t, tt.served, tt.size)
			srv.corrupt = tt.corrupt
			prefix := srv.url
			if tt.size == -1 {
				prefix += "/missing"
			}
			w := newTestMirrorWitness(t)
			const start = 257 * 256
			mirrorLog := Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: 66000, Prefix: prefix}
			addTestLogs(t, w, mirrorLog)
			checkNotStarted(t, w, log)
			if _, err := w.c.Backend.Fetch(t.Context(), "mirror/"+OriginHash(log.origin)+"/tile/1/001.p/1"); err == nil {
				t.Error("a tile was stored")
			}

			// The log recovers, and the mirror starts the next time the log
			// is added.
			good := serveTestLog(t, log, 70000)
			if tt.size == 1000 {
				// The small checkpoint is pending. The log has to submit a
				// newer one.
				addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: 66000, Prefix: good.url})
				checkNotStarted(t, w, log)
				code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 1000, 70000))
				if code != http.StatusOK {
					t.Fatalf("add-checkpoint: got %d, body %q", code, body)
				}
			}
			addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: 66000, Prefix: good.url})
			checkMirrorInfo(t, w, log, 70000, start)
			code, body := postAddEntries(t, w, log.addEntriesBody(t, start, 70000, 70000, nil, 0))
			if code != http.StatusOK {
				t.Fatalf("add-entries [%d, 70000): got %d, body %q", start, code, body)
			}
			checkMirrorSigs(t, w, log, 70000, body)
			checkMirrorTreeFrom(t, w, log, 70000, start)
		})
	}
}

// TestMirrorNotReady checks that a mirrored log that was never added in this
// run, and has no mirror checkpoint, is not ready for add-entries requests.
func TestMirrorNotReady(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	w := newTestMirrorWitness(t, log)
	log.grow(t, 600)
	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 600))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}

	w, err := NewWitness(t.Context(), restartConfig(t, w.c))
	fatalIfErr(t, err)
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("add-entries before the log is added: got %d, want 503 (body %q)", code, body)
	}

	addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey, Mirror: true})
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 600, 600))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint for the head: got %d, body %q", code, body)
	}
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [0, 600): got %d, body %q", code, body)
	}
	checkMirrorSigs(t, w, log, 600, body)
	checkMirrorTree(t, w, log, 600)
}

// TestMirrorMinIndexFirstCheckpoint checks that client add-checkpoint requests
// for a mirrored log with a minimum index are rejected with 503 until
// startMirror fetches the log's current checkpoint.
func TestMirrorMinIndexFirstCheckpoint(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	log.grow(t, 70000)
	srv := serveTestLog(t, log, 70000)
	w := newTestMirrorWitness(t)

	// While the log is unreachable, reject an old checkpoint from a client.
	const start = 257 * 256
	mirrorLog := Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: 66000, Prefix: srv.url + "/missing"}
	addTestLogs(t, w, mirrorLog)
	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 1000))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("add-checkpoint before the mirror starts: got %d, want 503 (body %q)", code, body)
	}
	if head, err := w.c.View.Head(t.Context(), log.origin); err != nil || head.N != 0 {
		t.Errorf("head of the view: got %v, %v, want size 0", head, err)
	}

	// Still rejected after a restart until AddLogs runs startMirror.
	w, err := NewWitness(t.Context(), restartConfig(t, w.c))
	fatalIfErr(t, err)
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 0, 1000))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("add-checkpoint before the log is added: got %d, want 503 (body %q)", code, body)
	}

	mirrorLog.Prefix = srv.url
	addTestLogs(t, w, mirrorLog)
	checkMirrorInfo(t, w, log, 70000, start)
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 0, 1000))
	if code != http.StatusConflict || body != "70000\n" {
		t.Fatalf("add-checkpoint of an old checkpoint: got %d and body %q, want 409 and 70000", code, body)
	}
	log.grow(t, 100)
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 70000, 70100))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}
}

// TestMirrorDisabled verifies that disabling MirrorKey lets the witness accept
// add-checkpoint requests for a log that was previously marked mirrored but
// never started mirroring.
func TestMirrorDisabled(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	log.grow(t, 70000)
	srv := serveTestLog(t, log, 70000)
	w := newTestMirrorWitness(t)

	addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey, Mirror: true, MinIndex: 66000, Prefix: srv.url + "/missing"})
	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 1000))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("add-checkpoint before the mirror starts: got %d, want 503 (body %q)", code, body)
	}

	keys := *configKeys(w.c)
	keys.mirror = nil
	w, err := NewWitness(t.Context(), newConfigWithKeys(t, &keys, w.c.Backend, w.c.Lock))
	fatalIfErr(t, err)
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 0, 1000))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint without a mirror key: got %d, body %q", code, body)
	}
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 0, 1000, 1000, nil, 0))
	if code == http.StatusOK {
		t.Errorf("add-entries without a mirror key: got 200, body %q", body)
	}
}
