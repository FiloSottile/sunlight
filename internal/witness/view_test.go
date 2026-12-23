package witness

import (
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"testing"
)

// TestMirrorPath checks that Config.MirrorPath moves published mirror
// checkpoints without moving tiles.
func TestMirrorPath(t *testing.T) {
	ctx := t.Context()
	config := newTestConfig(t, true)
	config.MirrorPath = "44363.48.9"
	w, err := NewWitness(ctx, config)
	fatalIfErr(t, err)
	log := newTestMirrorLog(t, "example.com/testlog")
	addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey, Mirror: true})
	log.grow(t, 600)
	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 600))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [0, 600): got %d, body %q", code, body)
	}

	hash := OriginHash(log.origin)
	checkpoint, err := w.c.Backend.Fetch(ctx, "44363.48.9/"+hash+"/checkpoint")
	fatalIfErr(t, err)
	if !strings.Contains(string(checkpoint), "— example.com/mirror ") {
		t.Errorf("checkpoint is not cosigned by the mirror:\n%s", checkpoint)
	}
	if _, err := w.c.Backend.Fetch(ctx, "mirror/"+hash+"/checkpoint"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("fetching mirror/<hash>/checkpoint: got %v, want fs.ErrNotExist", err)
	}
	if _, err := w.c.Backend.Fetch(ctx, "mirror/"+hash+"/tile/0/001"); err != nil {
		t.Errorf("fetching a tile: %v", err)
	}

	config = newTestConfig(t, true)
	config.MirrorPath = ""
	if _, err := NewWitness(ctx, config); err == nil {
		t.Error("NewWitness accepted a mirror key without a mirror path")
	}
}
