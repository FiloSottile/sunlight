package signer_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/signer"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// memLock is an in-memory [ctlog.LockBackend].
type memLock struct {
	mu sync.Mutex
	m  map[[sha256.Size]byte][]byte

	// failAfterWrite makes the next Create or Replace fail after persisting
	// the write.
	failAfterWrite bool
}

type memRow struct {
	id   [sha256.Size]byte
	data []byte
}

func (r *memRow) Bytes() []byte { return r.data }

func newMemLock() *memLock {
	return &memLock{m: make(map[[sha256.Size]byte][]byte)}
}

func (b *memLock) rows() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.m)
}

func (b *memLock) Fetch(ctx context.Context, id [sha256.Size]byte) (ctlog.LockedCheckpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.m[id]
	if !ok {
		return nil, ctlog.ErrLogNotFound
	}
	return &memRow{id: id, data: data}, nil
}

func (b *memLock) Create(ctx context.Context, id [sha256.Size]byte, new []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[id]; ok {
		return fmt.Errorf("row %x already exists", id)
	}
	b.m[id] = new
	if b.failAfterWrite {
		b.failAfterWrite = false
		return errors.New("injected error")
	}
	return nil
}

func (b *memLock) Replace(ctx context.Context, old ctlog.LockedCheckpoint, new []byte) (ctlog.LockedCheckpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o := old.(*memRow)
	if cur, ok := b.m[o.id]; !ok || !bytes.Equal(cur, o.data) {
		return nil, fmt.Errorf("row %x has changed", o.id)
	}
	b.m[o.id] = new
	if b.failAfterWrite {
		b.failAfterWrite = false
		return nil, errors.New("injected error")
	}
	return &memRow{id: o.id, data: new}, nil
}

// testLog is an in-memory log whose leaves are fmt.Sprintf("%s%d", salt, i).
type testLog struct {
	origin string
	hashes []tlog.Hash
}

func (l *testLog) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	hashes := make([]tlog.Hash, 0, len(indexes))
	for _, i := range indexes {
		hashes = append(hashes, l.hashes[i])
	}
	return hashes, nil
}

func newTestLog(t *testing.T, origin string, size int64, salt string) *testLog {
	t.Helper()
	l := &testLog{origin: origin}
	for i := range size {
		hashes, err := tlog.StoredHashes(i, fmt.Appendf(nil, "%s%d", salt, i), l)
		if err != nil {
			t.Fatal(err)
		}
		l.hashes = append(l.hashes, hashes...)
	}
	return l
}

func (l *testLog) tree(t *testing.T, size int64) tlog.Tree {
	t.Helper()
	hash, err := tlog.TreeHash(size, l)
	if err != nil {
		t.Fatal(err)
	}
	return tlog.Tree{N: size, Hash: hash}
}

func (l *testLog) proof(t *testing.T, oldSize, size int64) tlog.TreeProof {
	t.Helper()
	if oldSize == 0 || oldSize == size {
		return nil
	}
	proof, err := tlog.ProveTree(size, oldSize, l)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

// update advances l's head in v from oldSize to size.
func (l *testLog) update(t *testing.T, v signer.View, oldSize, size int64) (signer.Receipt, error) {
	t.Helper()
	return v.Update(t.Context(), l.origin, oldSize, l.tree(t, size), l.proof(t, oldSize, size))
}

func newView(t *testing.T, s *signer.Software, id string) signer.View {
	t.Helper()
	v, err := s.View(id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func newCosigner(t *testing.T, name string) *torchwood.CosignatureSigner {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	cs, err := torchwood.NewCosignatureSigner(name, k)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func newKey(t *testing.T, s *signer.Software, v signer.View, cs *torchwood.CosignatureSigner) signer.Key {
	t.Helper()
	k, err := s.Key(t.Context(), v, cs, true)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// checkSignature verifies that sig is a valid cosignature from k on (origin,
// tree), and that the signed note parses back to the exact same origin and
// tree.
func checkSignature(t *testing.T, k signer.Key, origin string, tree tlog.Tree, sig note.Signature) {
	t.Helper()
	want := torchwood.Checkpoint{Origin: origin, Tree: tree}
	signed := fmt.Sprintf("%s\n— %s %s\n", want, sig.Name, sig.Base64)
	n, err := note.Open([]byte(signed), note.VerifierList(k.Verifier()))
	if err != nil {
		t.Errorf("signature of %.40q doesn't verify: %v", origin, err)
		return
	}
	if got, err := torchwood.ParseCheckpoint(n.Text); err != nil || got != want {
		t.Errorf("signed text reads as %q, %v", n.Text, err)
	}
}

func TestUpdate(t *testing.T) {
	ctx := t.Context()
	s := signer.NewSoftware(newMemLock())
	v := newView(t, s, "https://example.com/view")
	log := newTestLog(t, "example.com/log", 20, "")
	fork := newTestLog(t, "example.com/log", 20, "fork")

	if head, err := v.Head(ctx, log.origin); err != nil || head != log.tree(t, 0) {
		t.Errorf("Head of a new log: got %v, %v, want the empty tree", head, err)
	}
	if _, err := v.Update(ctx, log.origin, 0, tlog.Tree{N: 0}, nil); !errors.Is(err, signer.ErrInconsistent) {
		t.Errorf("empty tree with the wrong hash: got %v, want ErrInconsistent", err)
	}
	if _, err := log.update(t, v, 0, 0); err != nil {
		t.Errorf("empty tree: %v", err)
	}
	if _, err := v.Update(ctx, log.origin, 0, log.tree(t, 5), log.proof(t, 2, 5)); !errors.Is(err, signer.ErrInconsistent) {
		t.Errorf("proof from the empty tree: got %v, want ErrInconsistent", err)
	}
	if _, err := log.update(t, v, 0, 5); err != nil {
		t.Fatalf("first update: %v", err)
	}

	var conflict *signer.ConflictError
	if _, err := log.update(t, v, 3, 10); !errors.As(err, &conflict) || conflict.Head != log.tree(t, 5) {
		t.Errorf("wrong old size: got %v, want a conflict at size 5", err)
	}
	if _, err := log.update(t, v, 0, 10); !errors.As(err, &conflict) || conflict.Head != log.tree(t, 5) {
		t.Errorf("old size zero: got %v, want a conflict at size 5", err)
	}
	if _, err := v.Update(ctx, log.origin, 5, log.tree(t, 3), nil); err == nil || errors.As(err, &conflict) {
		t.Errorf("smaller tree: got %v, want an error", err)
	}
	if _, err := fork.update(t, v, 5, 10); !errors.Is(err, signer.ErrInconsistent) {
		t.Errorf("fork: got %v, want ErrInconsistent", err)
	}
	if _, err := v.Update(ctx, log.origin, 5, fork.tree(t, 5), nil); !errors.Is(err, signer.ErrInconsistent) {
		t.Errorf("fork of the same size: got %v, want ErrInconsistent", err)
	}
	if _, err := v.Update(ctx, log.origin, 5, log.tree(t, 10), log.proof(t, 4, 10)); !errors.Is(err, signer.ErrInconsistent) {
		t.Errorf("proof from another size: got %v, want ErrInconsistent", err)
	}
	if head, err := v.Head(ctx, log.origin); err != nil || head != log.tree(t, 5) {
		t.Errorf("Head after failed updates: got %v, %v, want size 5", head, err)
	}

	if _, err := log.update(t, v, 5, 10); err != nil {
		t.Fatalf("second update: %v", err)
	}
	if _, err := log.update(t, v, 10, 10); err != nil {
		t.Errorf("update to the head: %v", err)
	}
	if head, err := v.Head(ctx, log.origin); err != nil || head != log.tree(t, 10) {
		t.Errorf("Head: got %v, %v, want size 10", head, err)
	}

	// Views and logs are independent.
	other := newView(t, s, "https://example.com/other")
	if head, err := other.Head(ctx, log.origin); err != nil || head.N != 0 {
		t.Errorf("Head in another view: got %v, %v, want the empty tree", head, err)
	}
	if _, err := fork.update(t, other, 0, 7); err != nil {
		t.Errorf("update in another view: %v", err)
	}
	if head, err := v.Head(ctx, "example.com/other-log"); err != nil || head.N != 0 {
		t.Errorf("Head of another log: got %v, %v, want the empty tree", head, err)
	}
}

// hostileStrings returns edge-case and adversarial strings (empty, whitespace,
// control characters, invalid UTF-8, forged checkpoint text, boundary lengths)
// to test as origins and view IDs. The signer must either reject each one or
// handle it without ambiguity.
func hostileStrings(t *testing.T) []string {
	t.Helper()
	// A full checkpoint for a forked log, used to test newline injection where
	// a single-line origin is expected.
	fork := newTestLog(t, "example.com/log", 20, "fork")
	checkpoint := torchwood.Checkpoint{Origin: "example.com/log", Tree: fork.tree(t, 10)}.String()
	return []string{
		"", " ", "\n", "\x00", "a",
		"example.com/log", "example.com/log\n", "\nexample.com/log", " example.com/log",
		"example.com\nlog", "example.com\r\nlog", "example.com\rlog",
		"example.com\x00log", "example.com\tlog", "example.com\x7flog",
		"example.com log", "example.com+log", "example.com\u2028log", "例え.jp/log",
		"example.com/\xff\xfe", "\xc0\x80", "— example.com/log",
		checkpoint, strings.TrimSuffix(checkpoint, "\n"),
		strings.Repeat("a", 255), strings.Repeat("a", 256),
		strings.Repeat("a", 1024), strings.Repeat("a", 1025),
		strings.Repeat("a", 1<<16-1), strings.Repeat("a", 1<<16), strings.Repeat("a", 1<<16+1),
	}
}

// TestHostileOrigins verifies that each hostile origin is either rejected
// without persisting any state, or survives a restart and produces signatures
// that parse back to the exact same origin.
func TestHostileOrigins(t *testing.T) {
	ctx := t.Context()
	lock := newMemLock()
	s := signer.NewSoftware(lock)
	v := newView(t, s, "https://example.com/view")
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := torchwood.NewCosignatureSigner("example.com/ed25519", priv)
	if err != nil {
		t.Fatal(err)
	}
	keys := []signer.Key{newKey(t, s, v, newCosigner(t, "example.com/mldsa")), newKey(t, s, v, ed)}
	log := newTestLog(t, "example.com/log", 20, "")

	heads := make(map[string]tlog.Tree)
	origins := hostileStrings(t)
	for i, origin := range origins {
		tree := log.tree(t, int64(1+i%20))
		rows := lock.rows()
		receipt, err := v.Update(ctx, origin, 0, tree, nil)
		if err != nil {
			if _, err := v.Head(ctx, origin); err == nil {
				t.Errorf("Head of rejected origin %.40q: got no error", origin)
			}
			if err := s.ImportHead(ctx, v, origin, tree); err == nil {
				t.Errorf("ImportHead of rejected origin %.40q: got no error", origin)
			}
			if lock.rows() != rows {
				t.Errorf("rejected origin %.40q left a row behind", origin)
			}
			continue
		}
		heads[origin] = tree
		for _, k := range keys {
			sig, err := k.SignCheckpoint(ctx, origin, tree, receipt)
			if err != nil {
				t.Errorf("SignCheckpoint of accepted origin %.40q with %s: %v", origin, k.Verifier().Name(), err)
				continue
			}
			checkSignature(t, k, origin, tree, sig)
		}
	}
	if len(heads) == 0 || len(heads) == len(origins) {
		t.Errorf("%d origins out of %d were accepted", len(heads), len(origins))
	}

	v = newView(t, signer.NewSoftware(lock), "https://example.com/view")
	for origin, tree := range heads {
		if head, err := v.Head(ctx, origin); err != nil || head != tree {
			t.Errorf("Head of origin %.40q after a restart: got %v, %v, want size %d", origin, head, err, tree.N)
		}
	}
}

// TestHostileViewIDs verifies that each hostile view ID is either rejected or
// isolated from every other view across restarts.
func TestHostileViewIDs(t *testing.T) {
	ctx := t.Context()
	lock := newMemLock()
	s := signer.NewSoftware(lock)
	log := newTestLog(t, "example.com/log", 20, "")

	heads := make(map[string]tlog.Tree)
	cosigners := make(map[string]*torchwood.CosignatureSigner)
	ids := hostileStrings(t)
	for i, id := range ids {
		v, err := s.View(id)
		if err != nil {
			continue
		}
		// If two view IDs collided on the same row, the second Update would fail.
		size := int64(1 + i%20)
		receipt, err := log.update(t, v, 0, size)
		if err != nil {
			t.Errorf("Update in view %.40q: %v", id, err)
			continue
		}
		cs := newCosigner(t, fmt.Sprintf("example.com/cosigner/%d", i))
		sig, err := newKey(t, s, v, cs).SignCheckpoint(ctx, log.origin, log.tree(t, size), receipt)
		if err != nil {
			t.Errorf("SignCheckpoint in view %.40q: %v", id, err)
			continue
		}
		checkSignature(t, newKey(t, s, v, cs), log.origin, log.tree(t, size), sig)
		heads[id], cosigners[id] = log.tree(t, size), cs
	}
	if len(heads) == 0 || len(heads) == len(ids) {
		t.Errorf("%d view IDs out of %d were accepted", len(heads), len(ids))
	}

	s = signer.NewSoftware(lock)
	other := newView(t, s, "https://example.com/other")
	for id, tree := range heads {
		v := newView(t, s, id)
		if head, err := v.Head(ctx, log.origin); err != nil || head != tree {
			t.Errorf("Head in view %.40q after a restart: got %v, %v, want size %d", id, head, err, tree.N)
		}
		if _, err := s.Key(ctx, v, cosigners[id], false); err != nil {
			t.Errorf("key of view %.40q after a restart: %v", id, err)
		}
		if _, err := s.Key(ctx, other, cosigners[id], true); err == nil {
			t.Errorf("key of view %.40q in another view: got no error", id)
		}
	}
}

func TestUpdateRestart(t *testing.T) {
	lock := newMemLock()
	log := newTestLog(t, "example.com/log", 20, "")
	v := newView(t, signer.NewSoftware(lock), "https://example.com/view")
	if _, err := log.update(t, v, 0, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := log.update(t, v, 5, 10); err != nil {
		t.Fatal(err)
	}

	v = newView(t, signer.NewSoftware(lock), "https://example.com/view")
	if head, err := v.Head(t.Context(), log.origin); err != nil || head != log.tree(t, 10) {
		t.Errorf("Head after a restart: got %v, %v, want size 10", head, err)
	}
	var conflict *signer.ConflictError
	if _, err := log.update(t, v, 5, 15); !errors.As(err, &conflict) || conflict.Head.N != 10 {
		t.Errorf("update from an old size: got %v, want a conflict at size 10", err)
	}
	if _, err := log.update(t, v, 10, 15); err != nil {
		t.Errorf("update after a restart: %v", err)
	}
}

// TestUpdateTwoSigners verifies that a Software instance won't issue a receipt
// for its cached head if another instance sharing the LockBackend has already
// advanced it.
func TestUpdateTwoSigners(t *testing.T) {
	for _, size := range []int64{0, 5} {
		lock := newMemLock()
		log := newTestLog(t, "example.com/log", 20, "")
		v1 := newView(t, signer.NewSoftware(lock), "https://example.com/view")
		v2 := newView(t, signer.NewSoftware(lock), "https://example.com/view")
		if _, err := log.update(t, v1, 0, size); err != nil {
			t.Fatal(err)
		}
		if _, err := log.update(t, v2, size, 10); err != nil {
			t.Fatal(err)
		}

		var conflict *signer.ConflictError
		if _, err := log.update(t, v1, size, size); err == nil || errors.As(err, &conflict) {
			t.Errorf("size %d: update to a head that moved: got %v, want a write error", size, err)
		}
		if _, err := log.update(t, v1, size, size); !errors.As(err, &conflict) || conflict.Head.N != 10 {
			t.Errorf("size %d: update after the write error: got %v, want a conflict at size 10", size, err)
		}
	}
}

// TestUpdateWriteError checks that Update re-fetches the head after a
// LockBackend write error, even if the write actually succeeded.
func TestUpdateWriteError(t *testing.T) {
	for _, first := range []bool{true, false} {
		lock := newMemLock()
		log := newTestLog(t, "example.com/log", 20, "")
		v := newView(t, signer.NewSoftware(lock), "https://example.com/view")
		if !first {
			if _, err := log.update(t, v, 0, 3); err != nil {
				t.Fatal(err)
			}
		}
		head, err := v.Head(t.Context(), log.origin)
		if err != nil {
			t.Fatal(err)
		}

		lock.failAfterWrite = true
		if _, err := log.update(t, v, head.N, 5); err == nil {
			t.Fatal("update with a failing LockBackend succeeded")
		}
		var conflict *signer.ConflictError
		if _, err := log.update(t, v, head.N, 10); !errors.As(err, &conflict) || conflict.Head != log.tree(t, 5) {
			t.Errorf("update after an error: got %v, want a conflict at size 5", err)
		}
		if _, err := log.update(t, v, 5, 5); err != nil {
			t.Errorf("update to the head after an error: %v", err)
		}
		if _, err := log.update(t, v, 5, 10); err != nil {
			t.Errorf("update from the head after an error: %v", err)
		}
	}
}

func TestSignCheckpoint(t *testing.T) {
	ctx := t.Context()
	lock := newMemLock()
	s := signer.NewSoftware(lock)
	v := newView(t, s, "https://example.com/view")
	cs := newCosigner(t, "example.com/cosigner")
	k := newKey(t, s, v, cs)
	log := newTestLog(t, "example.com/log", 20, "")

	r5, err := log.update(t, v, 0, 5)
	if err != nil {
		t.Fatal(err)
	}
	r10, err := log.update(t, v, 5, 10)
	if err != nil {
		t.Fatal(err)
	}

	// Receipts are bound to a specific view, log, and tree.
	if _, err := k.SignCheckpoint(ctx, log.origin, log.tree(t, 7), r5); !errors.Is(err, signer.ErrStaleReceipt) {
		t.Errorf("receipt for another tree: got %v, want ErrStaleReceipt", err)
	}
	if _, err := k.SignCheckpoint(ctx, "example.com/other-log", log.tree(t, 5), r5); !errors.Is(err, signer.ErrStaleReceipt) {
		t.Errorf("receipt for another log: got %v, want ErrStaleReceipt", err)
	}
	if _, err := k.SignCheckpoint(ctx, log.origin, log.tree(t, 5), nil); !errors.Is(err, signer.ErrStaleReceipt) {
		t.Errorf("no receipt: got %v, want ErrStaleReceipt", err)
	}
	other := newView(t, s, "https://example.com/other")
	otherKey := newKey(t, s, other, newCosigner(t, "example.com/other"))
	if _, err := otherKey.SignCheckpoint(ctx, log.origin, log.tree(t, 5), r5); !errors.Is(err, signer.ErrStaleReceipt) {
		t.Errorf("receipt of another view: got %v, want ErrStaleReceipt", err)
	}

	// A tree can be signed after the head moves on, and signed more than once.
	sig, err := k.SignCheckpoint(ctx, log.origin, log.tree(t, 5), r5)
	if err != nil {
		t.Fatalf("SignCheckpoint: %v", err)
	}
	checkSignature(t, k, log.origin, log.tree(t, 5), sig)
	for range 2 {
		sig, err = k.SignCheckpoint(ctx, log.origin, log.tree(t, 10), r10)
		if err != nil {
			t.Fatalf("SignCheckpoint: %v", err)
		}
		checkSignature(t, k, log.origin, log.tree(t, 10), sig)
	}

	// A key refuses to sign a tree smaller than one it already signed.
	if _, err := k.SignCheckpoint(ctx, log.origin, log.tree(t, 5), r5); err == nil || errors.Is(err, signer.ErrStaleReceipt) {
		t.Errorf("smaller tree: got %v, want an error", err)
	}
	// The restriction is shared across handles for the same public key.
	again, err := s.Key(ctx, v, cs, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.SignCheckpoint(ctx, log.origin, log.tree(t, 5), r5); err == nil || errors.Is(err, signer.ErrStaleReceipt) {
		t.Errorf("smaller tree with a reopened key: got %v, want an error", err)
	}

	// Receipts expire on restart; afterward, Update only issues receipts for
	// the head or larger trees.
	s = signer.NewSoftware(lock)
	v = newView(t, s, "https://example.com/view")
	k, err = s.Key(ctx, v, cs, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.SignCheckpoint(ctx, log.origin, log.tree(t, 10), r10); !errors.Is(err, signer.ErrStaleReceipt) {
		t.Errorf("receipt from before a restart: got %v, want ErrStaleReceipt", err)
	}
	var conflict *signer.ConflictError
	if _, err := log.update(t, v, 5, 5); !errors.As(err, &conflict) {
		t.Errorf("update to a tree before the head: got %v, want a conflict", err)
	}
	r10, err = log.update(t, v, 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.SignCheckpoint(ctx, log.origin, log.tree(t, 10), r10); err != nil {
		t.Errorf("SignCheckpoint after a restart: %v", err)
	}
}

func TestKeyView(t *testing.T) {
	ctx := t.Context()
	lock := newMemLock()
	s := signer.NewSoftware(lock)
	v := newView(t, s, "https://example.com/view")
	other := newView(t, s, "https://example.com/other")
	cs := newCosigner(t, "example.com/cosigner")

	if _, err := s.Key(ctx, v, cs, false); !errors.Is(err, signer.ErrKeyNotFound) {
		t.Errorf("missing key: got %v, want ErrKeyNotFound", err)
	}
	if _, err := s.Key(ctx, v, cs, true); err != nil {
		t.Fatalf("new key: %v", err)
	}
	for _, create := range []bool{true, false} {
		if _, err := s.Key(ctx, v, cs, create); err != nil {
			t.Errorf("existing key, create %v: %v", create, err)
		}
		if _, err := s.Key(ctx, other, cs, create); err == nil || errors.Is(err, signer.ErrKeyNotFound) {
			t.Errorf("key of another view, create %v: got %v, want an error", create, err)
		}
	}

	// Key-to-view bindings survive restarts and are keyed by public key, not
	// cosigner name.
	s = signer.NewSoftware(lock)
	other = newView(t, s, "https://example.com/other")
	if _, err := s.Key(ctx, other, cs, true); err == nil {
		t.Error("key of another view after a restart: got no error")
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"example.com/one", "example.com/two"} {
		cs, err := torchwood.NewCosignatureSigner(name, priv)
		if err != nil {
			t.Fatal(err)
		}
		view := []signer.View{newView(t, s, "https://example.com/view"), other}[i]
		if _, err := s.Key(ctx, view, cs, true); (err == nil) != (i == 0) {
			t.Errorf("Ed25519 key as %q: got %v", name, err)
		}
	}

	if _, err := s.View(""); err == nil {
		t.Error("empty view ID: got no error")
	}
	if _, err := signer.NewSoftware(newMemLock()).Key(ctx, v, cs, true); err == nil {
		t.Error("view of another signer: got no error")
	}
}

func TestSignSubtree(t *testing.T) {
	ctx := t.Context()
	s := signer.NewSoftware(newMemLock())
	v := newView(t, s, "https://example.com/view")
	k := newKey(t, s, v, newCosigner(t, "example.com/cosigner"))
	other := newKey(t, s, v, newCosigner(t, "example.com/other"))
	log := newTestLog(t, "example.com/log", 20, "")
	fork := newTestLog(t, "example.com/log", 20, "fork")

	tree := log.tree(t, 13)
	receipt, err := log.update(t, v, 0, 13)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.SignCheckpoint(ctx, log.origin, tree, receipt)
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := other.SignCheckpoint(ctx, log.origin, tree, receipt)
	if err != nil {
		t.Fatal(err)
	}
	// Advancing the head doesn't affect SignSubtree.
	if _, err := log.update(t, v, 13, 20); err != nil {
		t.Fatal(err)
	}

	subtree := func(l *testLog, start, end int64) (tlog.Hash, torchwood.SubtreeProof) {
		hash, err := torchwood.SubtreeHash(start, end, l)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := torchwood.ProveSubtree(13, start, end, log)
		if err != nil {
			t.Fatal(err)
		}
		return hash, proof
	}

	hash, proof := subtree(log, 8, 13)
	raw, err := k.SignSubtree(ctx, log.origin, tree, sig, 8, 13, hash, proof)
	if err != nil {
		t.Fatalf("SignSubtree: %v", err)
	}
	if !k.Verifier().VerifySubtreeRaw(log.origin, 8, 13, hash, raw) {
		t.Error("subtree signature doesn't verify")
	}

	if _, err := k.SignSubtree(ctx, log.origin, tree, otherSig, 8, 13, hash, proof); !errors.Is(err, signer.ErrInvalidSignature) {
		t.Errorf("checkpoint signed by another key: got %v, want ErrInvalidSignature", err)
	}
	if _, err := k.SignSubtree(ctx, log.origin, log.tree(t, 14), sig, 8, 13, hash, proof); !errors.Is(err, signer.ErrInvalidSignature) {
		t.Errorf("signature of another tree: got %v, want ErrInvalidSignature", err)
	}
	if _, err := k.SignSubtree(ctx, "example.com/other-log", tree, sig, 8, 13, hash, proof); !errors.Is(err, signer.ErrInvalidSignature) {
		t.Errorf("signature of another log: got %v, want ErrInvalidSignature", err)
	}
	forkHash, _ := subtree(fork, 8, 13)
	if _, err := k.SignSubtree(ctx, log.origin, tree, sig, 8, 13, forkHash, proof); !errors.Is(err, signer.ErrInconsistent) {
		t.Errorf("subtree of a fork: got %v, want ErrInconsistent", err)
	}
	if _, err := k.SignSubtree(ctx, log.origin, tree, sig, 8, 14, hash, proof); err == nil {
		t.Error("subtree past the tree: got no error")
	}
	if _, err := k.SignSubtree(ctx, log.origin, tree, sig, 7, 13, hash, proof); err == nil {
		t.Error("invalid subtree: got no error")
	}

	// Ed25519 keys don't support subtree signing.
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := torchwood.NewCosignatureSigner("example.com/ed25519", priv)
	if err != nil {
		t.Fatal(err)
	}
	ed := newKey(t, s, v, cs)
	receipt, err = log.update(t, v, 20, 20)
	if err != nil {
		t.Fatal(err)
	}
	edSig, err := ed.SignCheckpoint(ctx, log.origin, log.tree(t, 20), receipt)
	if err != nil {
		t.Fatal(err)
	}
	checkSignature(t, ed, log.origin, log.tree(t, 20), edSig)
	if _, err := ed.SignSubtree(ctx, log.origin, log.tree(t, 20), edSig, 0, 20, log.tree(t, 20).Hash, nil); err == nil {
		t.Error("subtree signature with an Ed25519 key: got no error")
	}
}

func TestImportHead(t *testing.T) {
	ctx := t.Context()
	lock := newMemLock()
	s := signer.NewSoftware(lock)
	v := newView(t, s, "https://example.com/view")
	log := newTestLog(t, "example.com/log", 20, "")

	if err := s.ImportHead(ctx, v, log.origin, log.tree(t, 0)); err != nil {
		t.Errorf("importing the empty tree: %v", err)
	}
	// Populate the negative cache before importing, to verify ImportHead
	// updates it.
	if head, err := v.Head(ctx, log.origin); err != nil || head.N != 0 {
		t.Fatalf("Head before the import: got %v, %v, want size 0", head, err)
	}
	for range 2 {
		if err := s.ImportHead(ctx, v, log.origin, log.tree(t, 5)); err != nil {
			t.Fatalf("ImportHead: %v", err)
		}
	}
	if head, err := v.Head(ctx, log.origin); err != nil || head != log.tree(t, 5) {
		t.Errorf("Head after the import: got %v, %v, want size 5", head, err)
	}
	if err := s.ImportHead(ctx, v, log.origin, log.tree(t, 6)); err == nil {
		t.Error("importing a different head: got no error")
	}
	if err := s.ImportHead(ctx, v, log.origin, log.tree(t, 0)); err == nil {
		t.Error("importing the empty tree over a head: got no error")
	}

	// Trees that cannot be encoded as a checkpoint are rejected without writing
	// a row.
	rows := lock.rows()
	negative := tlog.Tree{N: -1, Hash: log.tree(t, 5).Hash}
	if err := s.ImportHead(ctx, v, "example.com/other-log", negative); err == nil {
		t.Error("importing a tree of negative size: got no error")
	}
	if lock.rows() != rows {
		t.Error("importing a tree of negative size left a row behind")
	}

	v = newView(t, signer.NewSoftware(lock), "https://example.com/view")
	if head, err := v.Head(ctx, log.origin); err != nil || head != log.tree(t, 5) {
		t.Errorf("Head: got %v, %v, want size 5", head, err)
	}
	if _, err := log.update(t, v, 5, 10); err != nil {
		t.Errorf("update from an imported head: %v", err)
	}
}
