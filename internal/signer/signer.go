package signer

import (
	"context"
	"errors"
	"fmt"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A View tracks the latest accepted tree (head) for each log, keyed by origin.
//
// All methods must be safe for concurrent use.
type View interface {
	// Head returns the latest tree accepted for origin, or the empty tree if
	// Update has never succeeded for it.
	Head(ctx context.Context, origin string) (tlog.Tree, error)

	// Update advances origin's head to tree and returns a receipt once the new
	// head is durable.
	//
	// If oldSize does not match the current head's size, Update returns a
	// [*ConflictError]. Otherwise, proof must be an RFC 6962 Section 2.1.2
	// consistency proof from the current head to tree (and must be empty when
	// oldSize is 0). Invalid proofs return [ErrInconsistent].
	//
	// If tree equals the current head, Update is a no-op and returns a fresh
	// receipt. If tree has the same size as the head with a different hash,
	// Update returns [ErrInconsistent].
	//
	// On any other error, the write outcome is ambiguous and the head may have
	// moved to tree if the request was valid.
	Update(ctx context.Context, origin string, oldSize int64,
		tree tlog.Tree, proof tlog.TreeProof) (Receipt, error)
}

// A Key is a cosigner key permanently bound to a single [View].
//
// All methods must be safe for concurrent use.
type Key interface {
	// Verifier returns the cosignature verifier for this key.
	Verifier() *torchwood.CosignatureVerifier

	// SignCheckpoint cosigns tree for origin at the current time. receipt must
	// come from this key's view for the same origin and tree.
	//
	// It returns [ErrStaleReceipt] if receipt is invalid (for example, from
	// before a signer restart), and an error if this key has already signed a
	// larger tree for origin.
	SignCheckpoint(ctx context.Context, origin string, tree tlog.Tree,
		receipt Receipt) (note.Signature, error)

	// SignSubtree cosigns the subtree [start, end) with the given hash.
	//
	// sig must be this key's cosignature on the checkpoint for (origin, tree);
	// otherwise SignSubtree returns [ErrInvalidSignature]. proof must be a
	// subtree consistency proof from [start, end) to tree per
	// draft-ietf-plants-merkle-tree-certs-09 Section 4.4; invalid proofs return
	// [ErrInconsistent].
	//
	// Because sig already proves the key accepted tree, SignSubtree does not
	// need a receipt and works across restarts and for non-head trees. It
	// returns an error if the key algorithm does not support subtree signing.
	SignSubtree(ctx context.Context, origin string, tree tlog.Tree, sig note.Signature,
		start, end int64, hash tlog.Hash, proof torchwood.SubtreeProof) ([]byte, error)
}

// A Receipt is an opaque token proving a [View] accepted a tree for a log.
// Only the signer that issued it can verify it.
type Receipt []byte

// ConflictError is returned by [View.Update] when oldSize does not match the
// current head size.
type ConflictError struct {
	// Head is the current head of the log in the view.
	Head tlog.Tree
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("old size doesn't match the head of the view, which has size %d", e.Head.N)
}

// ErrInconsistent is returned when a tree or subtree consistency proof fails.
var ErrInconsistent = errors.New("tree is not consistent")

// ErrStaleReceipt is returned by [Key.SignCheckpoint] when a receipt is
// invalid, typically after a signer restart. Callers can obtain a fresh receipt
// from [View.Update] if the tree is still the head.
var ErrStaleReceipt = errors.New("receipt is not valid")

// ErrInvalidSignature is returned by [Key.SignSubtree] when sig is not a valid
// cosignature by this key on the given checkpoint.
var ErrInvalidSignature = errors.New("checkpoint is not signed by the key")
