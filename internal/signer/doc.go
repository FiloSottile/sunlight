// Package signer implements c2sp.org/tlog-cosignature checkpoint and subtree
// signing with split-view protection: a key never signs two inconsistent trees
// for the same log.
//
// # Views, keys, and receipts
//
// A [View] tracks the latest accepted tree ("head") for each log. Heads only
// advance along valid consistency proofs, so every head a view ever accepts
// for a log is mutually consistent.
//
// A [Key] is permanently bound to a single [View]. It only signs trees that its
// view has accepted, and never signs a timestamped checkpoint for a tree
// smaller than one it has already signed for that log.
//
// A [Receipt] is an opaque token proving a view accepted a specific tree.
// [View.Update] returns one once the new head is durable, and
// [Key.SignCheckpoint] requires one. Receipts decouple accepting a tree from
// signing it — for example, a mirror can accept a checkpoint into the view
// immediately and only cosign it after storing the log's tiles, even if the
// view has moved on in the meantime.
//
// The signer does not verify log signatures. Callers must verify a
// checkpoint's log signature before passing it to [View.Update]; otherwise an
// attacker could advance the head to a fake tree and lock the view's keys out
// of the real log.
//
// # Restarts
//
// Receipts are scoped to a single signer process and become invalid on restart
// ([Key.SignCheckpoint] returns [ErrStaleReceipt]). After a restart,
// [View.Update] can still issue a fresh receipt for the current head (or any
// larger consistent tree), but any tree smaller than the head can no longer be
// signed.
//
// Callers that need to sign long after [View.Update] should use a dedicated
// view and only update it when ready to sign.
//
// # Software signer
//
// [Software] wraps [torchwood.CosignatureSigner] and persists views and key
// bindings in a [ctlog.LockBackend] (one row per (view, log) head, plus one row
// per key recording its view).
//
// The LockBackend must never be rolled back (e.g. by restoring a backup), or
// keys could sign trees inconsistent with previously published checkpoints.
//
// Only one process should use a given view at a time. Atomic compare-and-swap
// on head rows prevents concurrent processes from signing inconsistent trees,
// but they could still sign consistent tree sizes with out-of-order timestamps.
package signer

import (
	_ "filippo.io/sunlight/internal/ctlog"
	_ "filippo.io/torchwood"
)
