package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/signer"
)

// legacyFixture holds LockBackend and Backend state for a legacy witness with
// five 1200-entry logs:
//
//   - witnessed: cosigned at size 600
//   - mirrored: pending checkpoint at 1200, mirror checkpoint at 600
//   - pending: mirrored, pending checkpoint at 600, no mirror checkpoint
//   - new: witnessed, no checkpoint yet
//   - newmirror: mirrored, no checkpoints yet
type legacyFixture struct {
	keys    *testKeys
	key     ed25519.PublicKey
	logs    map[string]*testMirrorLog
	backend map[string][]byte
	lock    map[[sha256.Size]byte][]byte
}

// newLegacyFixture builds a legacyFixture using either the v0.12.0 "origins"
// config format or the older "log_meta" format.
func newLegacyFixture(t *testing.T, format string) *legacyFixture {
	t.Helper()
	ctx := t.Context()

	// Legacy witnesses stored checkpoints in LockBackend with both log
	// signatures and cosignatures, the same format published to Backend today.
	// Generate them with a temporary witness.
	config := newTestConfig(t, true)
	w, err := NewWitness(ctx, config)
	fatalIfErr(t, err)
	f := &legacyFixture{keys: configKeys(config), logs: make(map[string]*testMirrorLog)}
	f.key, _, err = ed25519.GenerateKey(rand.Reader)
	fatalIfErr(t, err)
	for _, name := range []string{"witnessed", "mirrored", "pending", "new", "newmirror"} {
		log := newTestMirrorLog(t, "example.com/"+name)
		log.grow(t, 1200)
		f.logs[name] = log
		mirror := name == "mirrored" || name == "pending" || name == "newmirror"
		addTestLogs(t, w, Log{Origin: log.origin, VKey: log.vkey, Mirror: mirror})
	}
	for _, name := range []string{"witnessed", "mirrored", "pending"} {
		code, body := addCheckpoint(t, w, f.logs[name].addCheckpointBody(t, 0, 600))
		if code != http.StatusOK {
			t.Fatalf("add-checkpoint: got %d, body %q", code, body)
		}
	}
	code, body := postAddEntries(t, w, f.logs["mirrored"].addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [0, 600): got %d, body %q", code, body)
	}
	code, body = addCheckpoint(t, w, f.logs["mirrored"].addCheckpointBody(t, 600, 1200))
	if code != http.StatusOK {
		t.Fatalf("add-checkpoint: got %d, body %q", code, body)
	}
	backend := config.Backend.(*memBackend)
	f.backend = maps.Clone(backend.m)

	f.lock = make(map[[sha256.Size]byte][]byte)
	origins := make(map[string]storedLog)
	logMeta := make(map[string]any)
	for name, log := range f.logs {
		hash := OriginHash(log.origin)
		mirror := name == "mirrored" || name == "pending" || name == "newmirror"
		f.lock[legacyLockKey("witness log\n", f.key, log.origin)] = f.backend[hash+"/checkpoint"]
		if mirror {
			f.lock[legacyLockKey("mirror log\n", f.key, log.origin)] = f.backend["mirror/"+hash+"/checkpoint"]
		}
		keyHash := sha256.Sum256([]byte(log.vkey))
		f.lock[legacyLockKey("log key\n", f.key, string(keyHash[:]))] = []byte(log.vkey)
		origins[log.origin] = storedLog{Keys: []string{hex.EncodeToString(keyHash[:])}, Mirror: mirror}
		logMeta[log.origin] = map[string]any{"Verifiers": []string{log.vkey}, "Mirror": mirror}
	}
	var legacyConfig []byte
	switch format {
	case "origins":
		legacyConfig, err = json.Marshal(map[string]any{"origins": origins})
	case "log_meta":
		legacyConfig, err = json.Marshal(map[string]any{"log_meta": logMeta})
	default:
		t.Fatalf("unknown format %q", format)
	}
	fatalIfErr(t, err)
	f.lock[legacyLockKey("witness config\n", f.key, "")] = legacyConfig
	return f
}

func (f *legacyFixture) backends() (*memBackend, *memLockBackend) {
	return &memBackend{m: maps.Clone(f.backend)}, &memLockBackend{m: maps.Clone(f.lock)}
}

func (f *legacyFixture) migrate(t *testing.T, lock ctlog.LockBackend) error {
	t.Helper()
	s := signer.NewSoftware(lock)
	view, err := s.View("https://example.com/witness")
	fatalIfErr(t, err)
	config := &Config{
		ID:   "https://example.com/witness",
		View: view,
		Lock: lock,
		Log:  slog.New(testLogHandler(t)),
	}
	return MigrateLegacy(t.Context(), config, s, f.key)
}

// check starts a witness on the migrated state and checks that every log works.
func (f *legacyFixture) check(t *testing.T, backend ctlog.Backend, lock ctlog.LockBackend) *Witness {
	t.Helper()
	w, err := NewWitness(t.Context(), newConfigWithKeys(t, f.keys, backend, lock))
	fatalIfErr(t, err)

	all, mirrored := w.Logs()
	if want := []string{"example.com/mirrored", "example.com/new", "example.com/newmirror",
		"example.com/pending", "example.com/witnessed"}; !slices.Equal(all, want) {
		t.Errorf("got logs %q, want %q", all, want)
	}
	if want := []string{"example.com/mirrored", "example.com/newmirror",
		"example.com/pending"}; !slices.Equal(mirrored, want) {
		t.Errorf("got mirrored logs %q, want %q", mirrored, want)
	}

	// Re-add logs as startup log-list pulling does, which starts mirrors with
	// no mirror checkpoint.
	for _, origin := range all {
		l, _ := w.metaForOrigin(origin)
		addTestLogs(t, w, Log{Origin: origin, VKey: l.Verifiers[0].vkey, Mirror: l.Mirror})
	}

	for name, size := range map[string]int64{"witnessed": 600, "mirrored": 1200, "pending": 600} {
		head, err := w.c.View.Head(t.Context(), f.logs[name].origin)
		if err != nil || head.N != size || head.Hash != f.logs[name].treeHash(t, size) {
			t.Errorf("head of %s: got %v, %v, want size %d", name, head, err, size)
		}
	}

	log := f.logs["witnessed"]
	code, body := addCheckpoint(t, w, log.addCheckpointBody(t, 0, 1200))
	if code != http.StatusConflict || body != "600\n" {
		t.Errorf("add-checkpoint from size 0: got %d and body %q, want 409 and 600", code, body)
	}
	code, body = addCheckpoint(t, w, log.addCheckpointBody(t, 600, 1200))
	if code != http.StatusOK {
		t.Errorf("add-checkpoint: got %d, body %q", code, body)
	}

	// Pending checkpoints aren't migrated: "mirrored" falls back to its
	// committed mirror checkpoint (409 at 600), while "pending" has no mirror
	// checkpoint yet and returns 422 until the log resubmits.
	for name, size := range map[string]int64{"mirrored": 1200, "pending": 600} {
		log := f.logs[name]
		code, body := postAddEntries(t, w, log.addEntriesBody(t, 0, 0, 0, nil, 0))
		switch {
		case name == "pending" && code != http.StatusUnprocessableEntity:
			t.Errorf("add-entries for %s: got %d, want 422 (body %q)", name, code, body)
		case name == "mirrored" && (code != http.StatusConflict || !strings.HasPrefix(body, "600\n600\n")):
			t.Errorf("add-entries for %s: got %d and body %q, want 409 at 600", name, code, body)
		}
		code, body = addCheckpoint(t, w, log.addCheckpointBody(t, size, size))
		if code != http.StatusOK {
			t.Fatalf("add-checkpoint for the head of %s: got %d, body %q", name, code, body)
		}
	}

	log = f.logs["mirrored"]
	checkMirrorInfo(t, w, log, 1200, 600)
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 600, 1200, 1200, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [600, 1200): got %d, body %q", code, body)
	}
	checkMirrorSigs(t, w, log, 1200, body)
	checkMirrorTree(t, w, log, 1200)

	log = f.logs["pending"]
	checkMirrorInfo(t, w, log, 600, 0)
	code, body = postAddEntries(t, w, log.addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [0, 600): got %d, body %q", code, body)
	}
	checkMirrorTree(t, w, log, 600)

	for _, name := range []string{"new", "newmirror"} {
		code, body = addCheckpoint(t, w, f.logs[name].addCheckpointBody(t, 0, 600))
		if code != http.StatusOK {
			t.Errorf("add-checkpoint for %s: got %d, body %q", name, code, body)
		}
	}
	code, body = postAddEntries(t, w, f.logs["newmirror"].addEntriesBody(t, 0, 600, 600, nil, 0))
	if code != http.StatusOK {
		t.Fatalf("add-entries [0, 600): got %d, body %q", code, body)
	}
	checkMirrorTree(t, w, f.logs["newmirror"], 600)
	return w
}

func TestMigrateLegacy(t *testing.T) {
	for _, format := range []string{"origins", "log_meta"} {
		t.Run(format, func(t *testing.T) {
			f := newLegacyFixture(t, format)
			backend, lock := f.backends()
			fatalIfErr(t, f.migrate(t, lock))

			// Every legacy row (except vkeys, which are only read after the
			// config) should now be unparseable by older binaries.
			vkeys := make(map[string]bool)
			for _, log := range f.logs {
				vkeys[log.vkey] = true
			}
			for key, old := range f.lock {
				if vkeys[string(old)] {
					continue
				}
				if got := lock.m[key]; !bytes.Equal(got, slices.Concat([]byte(legacyMarker), old)) {
					t.Errorf("legacy row %x has contents %q after the migration, was %q", key, got, old)
				}
			}
			var v any
			if err := json.Unmarshal(lock.m[legacyLockKey("witness config\n", f.key, "")], &v); err == nil {
				t.Error("the legacy config is still valid JSON")
			}

			w := f.check(t, backend, lock)

			// Re-running MigrateLegacy after heads advance must be a no-op.
			fatalIfErr(t, f.migrate(t, lock))
			head, err := w.c.View.Head(t.Context(), f.logs["witnessed"].origin)
			if err != nil || head.N != 1200 {
				t.Errorf("head after a second migration: got %v, %v, want size 1200", head, err)
			}
		})
	}
}

func TestMigrateLegacyNoState(t *testing.T) {
	f := &legacyFixture{}
	var err error
	f.key, _, err = ed25519.GenerateKey(rand.Reader)
	fatalIfErr(t, err)
	lock := newMemLockBackend()
	fatalIfErr(t, f.migrate(t, lock))
	if len(lock.m) != 0 {
		t.Errorf("the migration made %d rows without legacy state", len(lock.m))
	}
}

// crashingLock wraps a LockBackend to fail writes starting at the crashAt-th
// write, either before or after applying that write.
type crashingLock struct {
	ctlog.LockBackend
	writes, crashAt int
	afterWrite      bool
}

func (l *crashingLock) crashed() bool { return l.writes >= l.crashAt }

func (l *crashingLock) Create(ctx context.Context, logID [sha256.Size]byte, new []byte) error {
	l.writes++
	if l.writes > l.crashAt || l.writes == l.crashAt && !l.afterWrite {
		return errors.New("injected crash")
	}
	if err := l.LockBackend.Create(ctx, logID, new); err != nil {
		return err
	}
	if l.writes == l.crashAt {
		return errors.New("injected crash")
	}
	return nil
}

func (l *crashingLock) Replace(ctx context.Context, old ctlog.LockedCheckpoint, new []byte) (ctlog.LockedCheckpoint, error) {
	l.writes++
	if l.writes > l.crashAt || l.writes == l.crashAt && !l.afterWrite {
		return nil, errors.New("injected crash")
	}
	c, err := l.LockBackend.Replace(ctx, old, new)
	if err != nil {
		return nil, err
	}
	if l.writes == l.crashAt {
		return nil, errors.New("injected crash")
	}
	return c, nil
}

// TestMigrateLegacyCrash injects a crash before and after every LockBackend
// write during MigrateLegacy and verifies that re-running completes cleanly.
func TestMigrateLegacyCrash(t *testing.T) {
	for _, format := range []string{"origins", "log_meta"} {
		for _, afterWrite := range []bool{false, true} {
			name := format + "/before write"
			if afterWrite {
				name = format + "/after write"
			}
			t.Run(name, func(t *testing.T) {
				f := newLegacyFixture(t, format)
				for crashAt := 1; ; crashAt++ {
					backend, lock := f.backends()
					crashing := &crashingLock{LockBackend: lock, crashAt: crashAt, afterWrite: afterWrite}
					err := f.migrate(t, crashing)
					if !crashing.crashed() {
						fatalIfErr(t, err)
						if crashAt < 10 {
							t.Errorf("the migration made %d writes", crashAt-1)
						}
						break
					}
					// A crash injected after a write can still succeed if
					// createRow's subsequent Fetch sees the written value.
					if err == nil && !afterWrite {
						t.Fatalf("the migration succeeded with a crash at write %d", crashAt)
					}
					if err := f.migrate(t, lock); err != nil {
						t.Fatalf("the migration after a crash at write %d failed: %v", crashAt, err)
					}
					f.check(t, backend, lock)
				}
			})
		}
	}
}
