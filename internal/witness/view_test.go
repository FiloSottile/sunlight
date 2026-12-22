package witness

import (
	"crypto/mldsa"
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"testing"

	"filippo.io/torchwood"
)

// TestMirrorWithoutWitness checks that a mirror-only witness (no WitnessKeys)
// accepts checkpoints without signing or publishing witness checkpoints, and
// still signs mirror checkpoints and subtrees.
func TestMirrorWithoutWitness(t *testing.T) {
	ctx := t.Context()
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	mirror, err := torchwood.NewCosignatureSigner("example.com/mirror", mirrorKey)
	fatalIfErr(t, err)
	config := newConfigWithKeys(t, &testKeys{mirror: mirror}, newMemBackend(), newMemLockBackend())
	w, err := NewWitness(ctx, config)
	fatalIfErr(t, err)
	log := newTestMirrorLog(t, "example.com/testlog")
	addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey, Mirror: true})
	log.grow(t, 600)

	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 600))
	if code != http.StatusOK || body != "" {
		t.Fatalf("add-checkpoint: got %d and body %q, want 200 and no body", code, body)
	}
	if _, err := w.c.Backend.Fetch(ctx, OriginHash(log.origin)+"/checkpoint"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("fetching the witness checkpoint: got %v, want fs.ErrNotExist", err)
	}
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 0, 600))
	if code != http.StatusConflict || body != "600\n" {
		t.Errorf("add-checkpoint from an old size: got %d and body %q, want 409 and 600", code, body)
	}

	code, body = postAddEntries(t, w, log.addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [0, 600): got %d, body %q", code, body)
	}
	checkMirrorSigs(t, w, log, 600, body)
	checkMirrorTree(t, w, log, 600)

	mirrorCheckpoint, err := w.c.Backend.Fetch(ctx, "mirror/"+OriginHash(log.origin)+"/checkpoint")
	fatalIfErr(t, err)
	hash, proof := proveSubtree(t, log.entries, 256, 512)
	signed := onlySignatureFrom(t, string(mirrorCheckpoint), mirror)
	code, body = signSubtree(t, w, subtreeRequest(256, 512, hash, proof, signed))
	if code != http.StatusOK {
		t.Fatalf("sign-subtree: got %d, body %q", code, body)
	}
	if !mirror.Verifier().VerifySubtreeRaw(log.origin, 256, 512, hash, decodeSubtreeSig(t, body)) {
		t.Error("subtree signature doesn't verify")
	}
}

// TestMirrorNoPendingAfterRestart checks that the pending checkpoint doesn't
// survive a restart, and that the log gets it back by submitting its
// checkpoint again.
func TestMirrorNoPendingAfterRestart(t *testing.T) {
	log := newTestMirrorLog(t, "example.com/testlog")
	w := newTestMirrorWitness(t, log)
	log.grow(t, 600)
	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 600))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}

	w = restartWitness(t, w)
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusUnprocessableEntity {
		t.Errorf("add-entries [0, 600) after a restart: got %d, want 422 (body %q)", code, body)
	}

	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 0, 600))
	if code != http.StatusConflict || body != "600\n" {
		t.Fatalf("add-checkpoint from the old size: got %d and body %q, want 409 and 600", code, body)
	}
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 600, 600))
	if code != http.StatusOK || !strings.Contains(body, "example.com/witness") {
		t.Fatalf("add-checkpoint for the head: got %d, body %q", code, body)
	}
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [0, 600): got %d, body %q", code, body)
	}
	checkMirrorSigs(t, w, log, 600, body)
	checkMirrorTree(t, w, log, 600)
}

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
