package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Software is a signer that keeps private keys in memory and persists views
// and key-to-view bindings in a [ctlog.LockBackend].
type Software struct {
	lock ctlog.LockBackend

	// receiptKey is an ephemeral per-process HMAC key used to authenticate
	// receipts, ensuring receipts from previous runs are rejected on restart.
	receiptKey [32]byte

	// heads caches each log's head per view, keyed by [headRow].
	// signed tracks the largest tree size each key has signed per origin, keyed
	// by [keyRow].
	mu     sync.Mutex
	heads  map[[sha256.Size]byte]*head
	signed map[[sha256.Size]byte]*signedSizes
}

// NewSoftware returns a Software signer backed by lock.
func NewSoftware(lock ctlog.LockBackend) *Software {
	s := &Software{
		lock:   lock,
		heads:  make(map[[sha256.Size]byte]*head),
		signed: make(map[[sha256.Size]byte]*signedSizes),
	}
	rand.Read(s.receiptKey[:])
	return s
}

// maxViewID bounds view ID lengths so they fit in the uint16 prefix used in
// row and receipt hashing.
const maxViewID = 1024

// View returns a handle to the view with the given ID. Nothing is written to
// the LockBackend until a log head is updated or a key is bound to the view.
func (s *Software) View(id string) (View, error) {
	if id == "" || len(id) > maxViewID {
		return nil, fmt.Errorf("signer: invalid view ID %q", id)
	}
	return &softwareView{s: s, id: id}, nil
}

type softwareView struct {
	s  *Software
	id string
}

// head caches a log's current tree in a view.
type head struct {
	mu     sync.Mutex
	loaded bool                   // false until loaded or after a write error; row and tree are invalid when false
	row    ctlog.LockedCheckpoint // unsigned c2sp.org/tlog-checkpoint; nil when no row exists (empty tree)
	tree   tlog.Tree
}

// emptyTree is the RFC 6962 Section 2.1 empty tree (size 0, SHA-256 of "").
var emptyTree = tlog.Tree{N: 0, Hash: tlog.Hash(sha256.Sum256(nil))}

// headRow returns the LockBackend row ID for origin's head in view.
func headRow(view, origin string) [sha256.Size]byte {
	h := sha256.New()
	h.Write(asn1.NullBytes) // domain separation from ctlog's own LockBackend keys
	h.Write([]byte("signer head\n"))
	binary.Write(h, binary.BigEndian, uint16(len(view)))
	h.Write([]byte(view))
	h.Write([]byte(origin))
	return [sha256.Size]byte(h.Sum(nil))
}

// validOrigin reports whether origin is valid as the first line of a signed
// checkpoint note, matching the length and character checks in
// [torchwood.ParseCheckpoint] and [note.Open].
//
// Rejecting newlines is critical: otherwise [torchwood.Checkpoint.String] could
// emit a valid checkpoint for a different log and tree.
func validOrigin(origin string) bool {
	isControl := func(r rune) bool { return r < 0x20 }
	return origin != "" && len(origin) <= 255 && utf8.ValidString(origin) &&
		strings.IndexFunc(origin, isControl) < 0
}

// head returns origin's cached head with h.mu held and h.loaded true.
// It reads from the LockBackend on first access or after a write error.
func (v *softwareView) head(ctx context.Context, origin string) (*head, error) {
	if !validOrigin(origin) {
		return nil, fmt.Errorf("signer: invalid origin %q", origin)
	}
	row := headRow(v.id, origin)
	v.s.mu.Lock()
	h, ok := v.s.heads[row]
	if !ok {
		h = &head{}
		v.s.heads[row] = h
	}
	v.s.mu.Unlock()

	h.mu.Lock()
	if h.loaded {
		return h, nil
	}
	stored, err := v.s.lock.Fetch(ctx, row)
	if errors.Is(err, ctlog.ErrLogNotFound) {
		h.row, h.tree, h.loaded = nil, emptyTree, true
		return h, nil
	}
	if err != nil {
		h.mu.Unlock()
		return nil, fmt.Errorf("signer: failed to fetch the head of %q: %w", origin, err)
	}
	c, err := torchwood.ParseCheckpoint(string(stored.Bytes()))
	if err == nil && c.Origin != origin {
		err = fmt.Errorf("origin is %q", c.Origin)
	}
	if err != nil {
		h.mu.Unlock()
		return nil, fmt.Errorf("signer: failed to parse the head of %q: %w", origin, err)
	}
	h.row, h.tree, h.loaded = stored, c.Tree, true
	return h, nil
}

// checkpointText encodes (origin, tree) as a c2sp.org/tlog-checkpoint,
// verifying it round-trips through [torchwood.ParseCheckpoint].
func checkpointText(origin string, tree tlog.Tree) ([]byte, error) {
	c := torchwood.Checkpoint{Origin: origin, Tree: tree}
	text := c.String()
	if parsed, err := torchwood.ParseCheckpoint(text); err != nil || parsed != c {
		return nil, fmt.Errorf("signer: tree of size %d of %q can't be encoded as a checkpoint", tree.N, origin)
	}
	return []byte(text), nil
}

func (v *softwareView) Head(ctx context.Context, origin string) (tlog.Tree, error) {
	h, err := v.head(ctx, origin)
	if err != nil {
		return tlog.Tree{}, err
	}
	defer h.mu.Unlock()
	return h.tree, nil
}

func (v *softwareView) Update(ctx context.Context, origin string, oldSize int64,
	tree tlog.Tree, proof tlog.TreeProof) (Receipt, error) {

	h, err := v.head(ctx, origin)
	if err != nil {
		return nil, err
	}
	defer h.mu.Unlock()

	if oldSize != h.tree.N {
		return nil, &ConflictError{Head: h.tree}
	}
	if tree.N < oldSize {
		return nil, fmt.Errorf("signer: tree size %d is smaller than old size %d", tree.N, oldSize)
	}
	switch {
	case tree.N == oldSize:
		if tree.Hash != h.tree.Hash || len(proof) != 0 {
			return nil, ErrInconsistent
		}
	case oldSize == 0:
		if len(proof) != 0 {
			return nil, ErrInconsistent
		}
	default:
		if err := tlog.CheckTree(proof, tree.N, tree.Hash, oldSize, h.tree.Hash); err != nil {
			return nil, ErrInconsistent
		}
	}

	encoded, err := checkpointText(origin, tree)
	if err != nil {
		return nil, err
	}

	// Invalidate the cache before writing: if the write fails, we don't know
	// whether the row was updated, so the next call must re-fetch it.
	h.loaded = false
	row := headRow(v.id, origin)
	var stored ctlog.LockedCheckpoint
	if h.row == nil {
		if err := v.s.lock.Create(ctx, row, encoded); err != nil {
			return nil, fmt.Errorf("signer: failed to create the head of %q: %w", origin, err)
		}
		stored, err = v.s.lock.Fetch(ctx, row)
		if err == nil && !bytes.Equal(stored.Bytes(), encoded) {
			err = errors.New("the head changed")
		}
	} else {
		stored, err = v.s.lock.Replace(ctx, h.row, encoded)
	}
	if err != nil {
		return nil, fmt.Errorf("signer: failed to store the head of %q: %w", origin, err)
	}
	h.row, h.tree, h.loaded = stored, tree, true

	return v.s.receipt(v.id, origin, tree), nil
}

// receipt computes an HMAC authenticating (view, origin, tree) for this run.
func (s *Software) receipt(view, origin string, tree tlog.Tree) Receipt {
	h := hmac.New(sha256.New, s.receiptKey[:])
	binary.Write(h, binary.BigEndian, uint16(len(view)))
	h.Write([]byte(view))
	binary.Write(h, binary.BigEndian, uint16(len(origin)))
	h.Write([]byte(origin))
	binary.Write(h, binary.BigEndian, tree.N)
	h.Write(tree.Hash[:])
	return h.Sum(nil)
}

// ImportHead initializes origin's head in view to tree. It is idempotent if
// the head is already tree, and fails if a different head is already stored.
//
// This is only intended for migrating pre-view state before any key in the
// view starts signing.
func (s *Software) ImportHead(ctx context.Context, view View, origin string, tree tlog.Tree) error {
	v, ok := view.(*softwareView)
	if !ok || v.s != s {
		return errors.New("signer: view is from a different signer")
	}
	h, err := v.head(ctx, origin)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	encoded, err := checkpointText(origin, tree)
	if err != nil {
		return err
	}
	if h.row != nil || tree == emptyTree {
		if h.tree != tree {
			return fmt.Errorf("signer: %q already has a different head", origin)
		}
		return nil
	}

	// Invalidate the cache before writing, as in Update.
	h.loaded = false
	row := headRow(v.id, origin)
	if err := s.lock.Create(ctx, row, encoded); err != nil {
		return fmt.Errorf("signer: failed to create the head of %q: %w", origin, err)
	}
	stored, err := s.lock.Fetch(ctx, row)
	if err == nil && !bytes.Equal(stored.Bytes(), encoded) {
		err = errors.New("the head changed")
	}
	if err != nil {
		return fmt.Errorf("signer: failed to store the head of %q: %w", origin, err)
	}
	h.row, h.tree, h.loaded = stored, tree, true
	return nil
}

// ErrKeyNotFound is returned by [Software.Key] when the key has no binding row
// in the LockBackend and create is false.
var ErrKeyNotFound = errors.New("signer: key not found")

// Key returns a [Key] for cs bound to view.
//
// Each public key's binding to its view is persisted in the LockBackend, so a
// key cannot be reused across views. If no binding exists yet, Key creates one
// when create is true and returns [ErrKeyNotFound] otherwise. Only pass
// create=true when initializing a new key, since a missing row can indicate a
// misconfigured or empty LockBackend.
func (s *Software) Key(ctx context.Context, view View, cs *torchwood.CosignatureSigner, create bool) (Key, error) {
	v, ok := view.(*softwareView)
	if !ok || v.s != s {
		return nil, errors.New("signer: view is from a different signer")
	}
	row, err := keyRow(cs.Verifier())
	if err != nil {
		return nil, err
	}
	stored, err := s.lock.Fetch(ctx, row)
	if errors.Is(err, ctlog.ErrLogNotFound) {
		if !create {
			return nil, ErrKeyNotFound
		}
		if err := s.lock.Create(ctx, row, []byte(v.id)); err != nil {
			return nil, fmt.Errorf("signer: failed to create key %q: %w", cs.Name(), err)
		}
		stored, err = s.lock.Fetch(ctx, row)
	}
	if err != nil {
		return nil, fmt.Errorf("signer: failed to fetch key %q: %w", cs.Name(), err)
	}
	if string(stored.Bytes()) != v.id {
		return nil, fmt.Errorf("signer: key %q belongs to view %q, not %q", cs.Name(), stored.Bytes(), v.id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	signed, ok := s.signed[row]
	if !ok {
		signed = &signedSizes{sizes: make(map[string]int64)}
		s.signed[row] = signed
	}
	return &softwareKey{s: s, view: v.id, cs: cs, signed: signed}, nil
}

// keyRow returns the LockBackend row ID for v's public key. Hashing the raw
// public key rather than the cosigner name prevents binding the same key to
// two views under different names.
func keyRow(v *torchwood.CosignatureVerifier) ([sha256.Size]byte, error) {
	h := sha256.New()
	h.Write(asn1.NullBytes)
	h.Write([]byte("signer key\n"))
	switch pub := v.PublicKey().(type) {
	case ed25519.PublicKey:
		h.Write([]byte("Ed25519\n"))
		h.Write(pub)
	case *mldsa.PublicKey:
		if pub.Parameters() != mldsa.MLDSA44() {
			return [sha256.Size]byte{}, fmt.Errorf("signer: unsupported ML-DSA parameters")
		}
		h.Write([]byte("ML-DSA-44\n"))
		h.Write(pub.Bytes())
	default:
		return [sha256.Size]byte{}, fmt.Errorf("signer: unsupported key type %T", pub)
	}
	return [sha256.Size]byte(h.Sum(nil)), nil
}

type softwareKey struct {
	s      *Software
	view   string
	cs     *torchwood.CosignatureSigner
	signed *signedSizes
}

// signedSizes tracks the largest tree size a key signed for each origin during
// this process lifetime. It does not need to be persisted: receipts don't
// survive restarts, and any receipt issued after a restart will be for a tree
// at least as large as the durable head (and thus anything previously signed).
type signedSizes struct {
	mu    sync.Mutex
	sizes map[string]int64
}

func (k *softwareKey) Verifier() *torchwood.CosignatureVerifier {
	return k.cs.Verifier()
}

func (k *softwareKey) SignCheckpoint(ctx context.Context, origin string, tree tlog.Tree,
	receipt Receipt) (note.Signature, error) {

	if !hmac.Equal(receipt, k.s.receipt(k.view, origin, tree)) {
		return note.Signature{}, ErrStaleReceipt
	}
	text, err := checkpointText(origin, tree)
	if err != nil {
		return note.Signature{}, err
	}

	k.signed.mu.Lock()
	defer k.signed.mu.Unlock()
	if tree.N < k.signed.sizes[origin] {
		return note.Signature{}, fmt.Errorf("signer: key %q already signed a tree of %q of size %d, larger than %d",
			k.cs.Name(), origin, k.signed.sizes[origin], tree.N)
	}
	sig, err := k.cs.Sign(text)
	if err != nil {
		return note.Signature{}, fmt.Errorf("signer: failed to sign checkpoint: %w", err)
	}
	k.signed.sizes[origin] = tree.N

	// Per c2sp.org/signed-note, the base64 payload is the 4-byte key hash
	// followed by the raw signature.
	b := binary.BigEndian.AppendUint32(nil, k.cs.KeyHash())
	b = append(b, sig...)
	return note.Signature{
		Name:   k.cs.Name(),
		Hash:   k.cs.KeyHash(),
		Base64: base64.StdEncoding.EncodeToString(b),
	}, nil
}

func (k *softwareKey) SignSubtree(ctx context.Context, origin string, tree tlog.Tree, sig note.Signature,
	start, end int64, hash tlog.Hash, proof torchwood.SubtreeProof) ([]byte, error) {

	if !validOrigin(origin) {
		return nil, fmt.Errorf("signer: invalid origin %q", origin)
	}
	text, err := checkpointText(origin, tree)
	if err != nil {
		return nil, err
	}
	if sig.Name != k.cs.Name() || sig.Hash != k.cs.KeyHash() {
		return nil, ErrInvalidSignature
	}
	b, err := base64.StdEncoding.DecodeString(sig.Base64)
	if err != nil || len(b) < 4 || binary.BigEndian.Uint32(b) != sig.Hash {
		return nil, ErrInvalidSignature
	}
	if !k.cs.Verifier().Verify(text, b[4:]) {
		return nil, ErrInvalidSignature
	}

	if !torchwood.ValidSubtree(start, end) || end > tree.N {
		return nil, fmt.Errorf("signer: [%d, %d) is not a subtree of a tree of size %d", start, end, tree.N)
	}
	if err := torchwood.CheckSubtree(proof, tree.N, tree.Hash, start, end, hash); err != nil {
		return nil, ErrInconsistent
	}

	s, err := k.cs.SignSubtreeRaw(origin, start, end, hash)
	if err != nil {
		return nil, fmt.Errorf("signer: failed to sign subtree: %w", err)
	}
	return s, nil
}
