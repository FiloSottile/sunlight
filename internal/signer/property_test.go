package signer_test

import (
	"crypto/ed25519"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"filippo.io/sunlight/internal/signer"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// TestSignaturesFollowViews fuzz-tests Software with random sequences of
// updates, checkpoint signings, subtree signings, and restarts across two views
// (with occasional injected faults such as swapped keys, origins, or proofs).
//
// Every produced signature is parsed back from its signed note text, just as a
// verifier would, to assert that:
//   - every head accepted by a view for a given origin is mutually consistent;
//   - a key only signs checkpoints its view accepted, in non-decreasing size
//     order; and
//   - a key only signs subtrees belonging to a checkpoint it signed.
func TestSignaturesFollowViews(t *testing.T) {
	for seed := range uint64(8) {
		t.Run(fmt.Sprint("seed=", seed), func(t *testing.T) {
			p := newPropertyTest(t, seed)
			for range 2000 {
				switch n := p.rand.IntN(100); {
				case n < 40:
					p.update()
				case n < 75:
					p.signCheckpoint()
				case n < 97:
					p.signSubtree()
				default:
					p.restart()
				}
			}
			for _, op := range []string{"Update", "SignCheckpoint with ML-DSA", "SignCheckpoint with Ed25519", "SignSubtree"} {
				if p.accepted[op] == 0 || p.rejected[op] == 0 {
					t.Errorf("%s: %d calls succeeded and %d failed, want some of each", op, p.accepted[op], p.rejected[op])
				}
			}
		})
	}
}

const propertyLogSize = 400

type propertyTest struct {
	t    *testing.T
	rand *rand.Rand
	lock *memLock

	// Independent leaf sequences that may be submitted under any origin,
	// acting as mutually inconsistent forks of one another.
	logs    []*testLog
	origins []string
	hostile []string

	viewIDs   []string
	cosigners []*torchwood.CosignatureSigner
	keyView   []int // viewIDs index bound to each cosigner

	// epoch increments on each restart, invalidating earlier receipts.
	epoch int
	views []signer.View
	keys  []signer.Key

	heads    []map[string][]tlog.Tree // accepted trees per view and origin, oldest first
	receipts []propertyReceipt
	// Checkpoint signatures produced by each key (oldest first), recording the
	// origin and tree parsed from the signed note rather than the call args.
	signatures []propertySignature

	accepted, rejected map[string]int
}

type propertyReceipt struct {
	epoch   int
	view    int
	origin  string
	tree    tlog.Tree
	receipt signer.Receipt
}

type propertySignature struct {
	key    int
	origin string
	tree   tlog.Tree
	sig    note.Signature
}

func newPropertyTest(t *testing.T, seed uint64) *propertyTest {
	p := &propertyTest{
		t:        t,
		rand:     rand.New(rand.NewPCG(seed, 0)),
		lock:     newMemLock(),
		origins:  []string{"example.com/log", "example.com/other-log"},
		hostile:  hostileStrings(t),
		viewIDs:  []string{"https://example.com/view", "https://example.com/other-view"},
		accepted: make(map[string]int),
		rejected: make(map[string]int),
	}
	for i := range 4 {
		p.logs = append(p.logs, newTestLog(t, "", propertyLogSize, fmt.Sprintf("log %d, leaf ", i)))
	}
	for v := range p.viewIDs {
		p.heads = append(p.heads, make(map[string][]tlog.Tree))
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		ed, err := torchwood.NewCosignatureSigner(fmt.Sprintf("example.com/ed25519/%d", v), priv)
		if err != nil {
			t.Fatal(err)
		}
		p.cosigners = append(p.cosigners, newCosigner(t, fmt.Sprintf("example.com/mldsa/%d", v)), ed)
		p.keyView = append(p.keyView, v, v)
	}
	p.views = make([]signer.View, len(p.viewIDs))
	p.keys = make([]signer.Key, len(p.cosigners))
	p.start(true)
	return p
}

// start initializes a fresh Software signer on p.lock, simulating a restart.
func (p *propertyTest) start(create bool) {
	s := signer.NewSoftware(p.lock)
	for i, id := range p.viewIDs {
		p.views[i] = newView(p.t, s, id)
	}
	for i, cs := range p.cosigners {
		k, err := s.Key(p.t.Context(), p.views[p.keyView[i]], cs, create)
		if err != nil {
			p.t.Fatal(err)
		}
		p.keys[i] = k
	}
}

func (p *propertyTest) restart() {
	p.epoch++
	p.start(false)
	for v, heads := range p.heads {
		for origin, trees := range heads {
			want := trees[len(trees)-1]
			if head, err := p.views[v].Head(p.t.Context(), origin); err != nil || head != want {
				p.t.Errorf("Head of %.40q after a restart: got %v, %v, want size %d", origin, head, err, want.N)
			}
		}
	}
}

func pick[E any](p *propertyTest, s []E) E {
	return s[p.rand.IntN(len(s))]
}

// origin picks a normal origin, a hostile string, or a checkpoint text (without
// its trailing newline) to test injection into the checkpoint header.
func (p *propertyTest) origin() string {
	switch n := p.rand.IntN(20); {
	case n < 14:
		return pick(p, p.origins)
	case n < 17:
		return pick(p, p.hostile)
	default:
		c := torchwood.Checkpoint{Origin: pick(p, p.origins), Tree: p.tree()}
		return strings.TrimSuffix(c.String(), "\n")
	}
}

func (p *propertyTest) tree() tlog.Tree {
	return pick(p, p.logs).tree(p.t, p.rand.Int64N(propertyLogSize+1))
}

// logsOf returns all test logs that contain tree as a prefix. The empty tree
// matches every log; a corrupted hash matches none.
func (p *propertyTest) logsOf(tree tlog.Tree) []*testLog {
	var logs []*testLog
	for _, l := range p.logs {
		if tree.N >= 0 && tree.N <= propertyLogSize && l.tree(p.t, tree.N) == tree {
			logs = append(logs, l)
		}
	}
	return logs
}

// consistent reports whether a and b belong to a common log (or are equal).
// The empty tree is consistent with any tree, including one with an arbitrary
// hash, because a view accepts any first tree for an origin.
func (p *propertyTest) consistent(a, b tlog.Tree) bool {
	empty := p.logs[0].tree(p.t, 0)
	if a == b || a == empty || b == empty {
		return true
	}
	return a.N != b.N && slices.ContainsFunc(p.logsOf(a), func(l *testLog) bool {
		return slices.Contains(p.logsOf(b), l)
	})
}

func (p *propertyTest) update() {
	v := p.rand.IntN(len(p.views))
	origin := p.origin()
	trees := p.heads[v][origin]

	// Start from a valid extension of the current head.
	var headSize int64
	l := pick(p, p.logs)
	if len(trees) > 0 {
		head := trees[len(trees)-1]
		headSize = head.N
		if logs := p.logsOf(head); len(logs) > 0 {
			l = pick(p, logs)
		}
	}
	oldSize := headSize
	size := min(oldSize+p.rand.Int64N(6), propertyLogSize)

	// Occasionally perturb one argument to exercise rejection paths.
	switch p.rand.IntN(25) {
	case 0:
		oldSize = pick(p, []int64{0, p.rand.Int64N(headSize + 1), headSize + 1})
		size = min(oldSize+p.rand.Int64N(6), propertyLogSize)
	case 1:
		size = p.rand.Int64N(oldSize + 1)
	case 2:
		l = pick(p, p.logs)
	}
	tree := l.tree(p.t, size)
	var proof tlog.TreeProof
	if 0 < oldSize && oldSize < size {
		proof = l.proof(p.t, oldSize, size)
	}
	switch p.rand.IntN(25) {
	case 0:
		tree.Hash[0] ^= 1
	case 1:
		proof = nil
	case 2:
		other := p.rand.Int64N(propertyLogSize + 1)
		proof = l.proof(p.t, min(other, size), max(other, size))
	}

	receipt, err := p.views[v].Update(p.t.Context(), origin, oldSize, tree, proof)
	if err != nil {
		p.rejected["Update"]++
		return
	}
	p.accepted["Update"]++
	if oldSize != headSize {
		p.t.Errorf("Update of %.40q from size %d succeeded, but the head has size %d", origin, oldSize, headSize)
	}
	for _, prev := range trees {
		if prev.N > tree.N || !p.consistent(prev, tree) {
			p.t.Errorf("Update of %.40q to size %d succeeded, but the view accepted another tree of size %d", origin, tree.N, prev.N)
		}
	}
	if head, err := p.views[v].Head(p.t.Context(), origin); err != nil || head != tree {
		p.t.Errorf("Head of %.40q after an update: got %v, %v, want size %d", origin, head, err, tree.N)
	}
	p.heads[v][origin] = append(trees, tree)
	p.receipts = append(p.receipts, propertyReceipt{p.epoch, v, origin, tree, receipt})
}

func (p *propertyTest) signCheckpoint() {
	if len(p.receipts) == 0 {
		return
	}
	// Pick a receipt and a matching key from its view.
	r := pick(p, p.receipts)
	k := p.rand.IntN(len(p.keys))
	for p.keyView[k] != r.view {
		k = p.rand.IntN(len(p.keys))
	}
	origin, tree := r.origin, r.tree

	// Occasionally swap one argument to exercise rejection paths.
	switch p.rand.IntN(25) {
	case 0:
		k = p.rand.IntN(len(p.keys))
	case 1:
		origin = p.origin()
	case 2:
		tree = p.tree()
	}

	op := "SignCheckpoint with ML-DSA"
	if k%2 == 1 {
		op = "SignCheckpoint with Ed25519"
	}
	sig, err := p.keys[k].SignCheckpoint(p.t.Context(), origin, tree, r.receipt)
	if err != nil {
		p.rejected[op]++
		return
	}
	p.accepted[op]++
	if r.epoch != p.epoch {
		p.t.Errorf("%s of %.40q succeeded with a receipt from before a restart", op, origin)
	}

	// Parse origin and tree back from the signed note, as a verifier would.
	text := torchwood.Checkpoint{Origin: origin, Tree: tree}.String()
	signed := fmt.Sprintf("%s\n— %s %s\n", text, sig.Name, sig.Base64)
	n, err := note.Open([]byte(signed), note.VerifierList(p.cosigners[k].Verifier()))
	if err != nil {
		p.t.Errorf("signature of %.40q doesn't verify: %v", origin, err)
		return
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		p.t.Errorf("signed text of %.40q is not a checkpoint: %v", origin, err)
		return
	}
	if !slices.Contains(p.heads[p.keyView[k]][c.Origin], c.Tree) {
		p.t.Errorf("%s signed a tree of size %d of %q, which the view did not accept (the call was for %.40q)",
			op, c.N, c.Origin, origin)
	}
	for _, prev := range p.signatures {
		if prev.key == k && prev.origin == c.Origin && prev.tree.N > c.N {
			p.t.Errorf("%s signed a tree of size %d of %q after one of size %d", op, c.N, c.Origin, prev.tree.N)
		}
	}
	p.signatures = append(p.signatures, propertySignature{k, c.Origin, c.Tree, sig})
}

func (p *propertyTest) signSubtree() {
	if len(p.signatures) == 0 {
		return
	}
	// Pick a previously signed checkpoint and a log matching its tree.
	s := pick(p, p.signatures)
	k, origin, tree := s.key, s.origin, s.tree
	l := pick(p, p.logs)
	if logs := p.logsOf(tree); len(logs) > 0 {
		l = pick(p, logs)
	}

	// Occasionally swap one argument to exercise rejection paths.
	wrong := p.rand.IntN(25)
	switch wrong {
	case 0:
		k = p.rand.IntN(len(p.keys))
	case 1:
		origin = p.origin()
	case 2:
		tree = p.tree()
	case 3:
		l = pick(p, p.logs)
	}

	if tree.N == 0 {
		return
	}
	end := 1 + p.rand.Int64N(tree.N)
	start := p.rand.Int64N(end)
	for !torchwood.ValidSubtree(start, end) {
		start = p.rand.Int64N(end)
	}
	if wrong == 4 {
		end = p.rand.Int64N(propertyLogSize + 1)
	}
	hash, err := torchwood.SubtreeHash(start, end, l)
	if err != nil {
		return
	}
	// ProveSubtree returns nil if the range is invalid; SignSubtree must reject it.
	proof, _ := torchwood.ProveSubtree(tree.N, start, end, l)

	raw, err := p.keys[k].SignSubtree(p.t.Context(), origin, tree, s.sig, start, end, hash, proof)
	if err != nil {
		p.rejected["SignSubtree"]++
		return
	}
	p.accepted["SignSubtree"]++
	if !p.cosigners[k].Verifier().VerifySubtreeRaw(origin, start, end, hash, raw) {
		p.t.Errorf("subtree signature of %.40q doesn't verify", origin)
	}

	// Verify the signed subtree actually belongs to some checkpoint k signed.
	if !slices.ContainsFunc(p.signatures, func(s propertySignature) bool {
		if s.key != k || s.origin != origin || end > s.tree.N {
			return false
		}
		if start == 0 && end == s.tree.N && hash == s.tree.Hash {
			return true
		}
		return slices.ContainsFunc(p.logsOf(s.tree), func(l *testLog) bool {
			h, err := torchwood.SubtreeHash(start, end, l)
			return err == nil && h == hash
		})
	}) {
		p.t.Errorf("SignSubtree signed [%d, %d) of %q, which is in no tree the key signed", start, end, origin)
	}
}
