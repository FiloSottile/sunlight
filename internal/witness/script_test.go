package witness

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	mathrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"crypto/mldsa"

	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/signer"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// TestScript runs every script in testdata/script/*.txt against an in-memory
// witness (example.com/witness, with mirror example.com/mirror).
//
// Each non-blank line is a step; '#' starts a comment. Unless a script declares
// its own logs with "log", it gets a single mirrored log, example.com/testlog.
// Scripts run inside a synctest bubble, so time only advances on "sleep" and
// every cosignature must carry the current bubble timestamp.
//
// After every step, [script.check] verifies all invariants across the witness's
// in-memory state, LockBackend rows, and Backend bucket.
//
// # Configuration
//
//	witness [no-mirror] [no-witness-keys]
//	log NAME [unmirrored] [unknown] [min-index=N] [wrong-key] [bad-key]
//	restart [no-logs] [-> error]
//	add-logs
//
// "witness" disables the mirror key or witness keys for subsequent witness
// instances.
//
// "log" configures example.com/NAME in the log list (defaulting to mirrored).
// "unmirrored" makes it witness-only; "unknown" omits it from the list;
// "min-index=N" sets its minimum index (or "max" for a fully prunable log);
// "wrong-key" lists it under a different signing key; "bad-key" lists a
// malformed vkey. Other steps target the first declared log unless they pass
// log=NAME.
//
// The witness starts lazily on the first non-configuration step and immediately
// calls AddLogs. "restart" constructs a fresh Witness backed by the same
// in-memory stores (simulating a process restart) and calls AddLogs unless
// "no-logs" is given. With "-> error", NewWitness is expected to fail, leaving
// the witness down until the next restart. "add-logs" re-runs AddLogs with the
// current log list.
//
// # Logs
//
//	grow N
//	publish [N] [wrong-key] [as=NAME]
//	fetched [none] [PATH] [!PATH]
//
// "grow" appends N entries to the log.
//
// "publish" serves tree size N (default: the full log) on the log's mock
// c2sp.org/tlog-tiles read API, which startMirror queries for logs with a
// minimum index. Until the first "publish", the read API returns 404.
// "wrong-key" signs the served checkpoint with a different key; "as=NAME"
// serves log NAME's data at this log's URL.
//
// "fetched" asserts which read-API paths the witness requested since the last
// "fetched" step: PATH must have been fetched, !PATH must not, and "none"
// requires zero requests.
//
// # Requests
//
//	add-checkpoint [OLD NEW] [unsigned] [wrong-key] [fork] [bad-root] [extension]
//		[bad-proof] [no-proof] [extra-proof] [forged-cosignature] -> CODE [size=N]
//	add-entries START END [packages=N] [cut=PLACE] [corrupt=PART] [ticket=NAME]
//		[tampered] [gzip] -> CODE [pending=N] [next=N] [ticket=NAME] [no-receipt]
//	sign-subtree START END [size=N] [with=KEYS] [wrong-hash] [bad-proof] -> CODE
//
// "add-checkpoint" submits tree size NEW with a consistency proof from OLD
// (defaulting to the last accepted size and the full log). Modifiers inject
// invalid inputs: "unsigned", "wrong-key", "fork" (same size, different first
// entry), "bad-root" (flipped root hash bit), "extension" (extra checkpoint
// line), "bad-proof", "no-proof", "extra-proof", and "forged-cosignature" (an
// invalid signature line matching the witness's own name and key hash).
//
// "add-entries" uploads entries [START, END) with subtree proofs against tree
// size END. "packages=N" stops after N 256-entry packages; "cut=PLACE"
// truncates the last package (all, entries, count, or proof); "corrupt=PART"
// flips a bit in the first entry or last proof hash; "ticket=NAME" attaches a
// previously saved ticket (or "garbage").
//
// "sign-subtree" requests a subtree cosignature for [START, END) under a
// checkpoint of size N (default: the last cosigned size). "with=KEYS" selects
// the note signatures as a "+"-separated list of log, ed25519, witness (ML-DSA),
// and mirror (default: witness), reusing cosignatures from earlier responses.
//
// Everything after "->" specifies the expected response: HTTP status code (or
// "panic" when triggered by an "at" hook) plus optional body assertions.
// "ticket=NAME" saves the returned mirror-info ticket under NAME.
//
// Every response is also checked against general invariants:
//
//   - 500 is forbidden unless an injected fault (or concurrent witness write)
//     triggered during the call.
//   - 503 is forbidden once the mirrored log has a next entry.
//   - Cosignatures in 200 responses must verify against the log's tree with the
//     current timestamp, and mirror cosignatures must appear on the published
//     mirror checkpoint.
//   - No key may sign a smaller checkpoint at a later timestamp than one it
//     previously signed.
//   - add-checkpoint must not return 200 for invalid inputs or while a pruned
//     mirror is still waiting to start.
//   - sign-subtree returns 200 if and only if the note has a single valid
//     ML-DSA cosignature from this witness and a valid subtree proof; the
//     returned subtree signature must verify under that same key.
//
// # Failures and concurrency
//
//	fail OP TARGET [after] [corrupt]
//	at commit: STEP
//	at package START: STEP
//	other: STEP
//	at OP TARGET: other: STEP
//	parallel: STEP | STEP...
//	sleep DURATION
//
// "fail" arms a one-shot error on the next matching store or read-API call.
// With "after", the write succeeds before returning an error. Targets:
//   - Bucket (upload, fetch): checkpoint, mirror-checkpoint, tile, data-tile,
//     hash-tile, or a key suffix like tile/0/001.
//   - LockBackend (fetch, create, replace): head-row, mirror-row, config-row,
//     key-row.
//   - Log read API (serve): log-checkpoint, log-tile, or a path suffix. With
//     "corrupt", serves the response with a flipped bit instead of 500.
//
// "at commit:" and "at package START:" run STEP synchronously inside the next
// add-entries handler (right before commit or before processing the package
// starting at START). STEP may be another request or "panic".
//
// "other:" runs STEP on a second Witness sharing the same stores and keys,
// simulating two processes running concurrently. It starts lazily on first use
// and is replaced by "other: restart". While a witness holds stale cached
// rows modified by the other process, its requests are allowed to return 500
// and memory-vs-store checks are relaxed.
//
// "at OP TARGET: other: STEP" intercepts the next matching store/read-API call
// and runs STEP on the other witness before letting the operation proceed.
//
// "parallel:" launches each "|"-separated request or add-logs step in its own
// goroutine and releases them at a barrier once all are ready to enter the
// witness. Steps may omit "->" since outcomes depend on execution order.
//
// # Checks
//
//	state [head=N] [view=N] [checkpoint=N] [pending=N] [receipt=N] [next=N] [mirror=N]
//		[published=N]
//	converge
//
// "state" asserts sizes (or "none") for: LockBackend view head (head), cached
// in-memory view head (view), published witness checkpoint (checkpoint),
// pending checkpoint (pending), whether pending has a receipt (receipt=0/1),
// next entry (next), LockBackend mirror checkpoint row (mirror), and published
// mirror checkpoint (published).
//
// "converge" drives a c2sp.org/tlog-mirror client loop until the mirror
// checkpoint catches up to the full log, submitting checkpoints and calling
// add-logs when needed, and fails if convergence takes more than 10 requests.
func TestScript(t *testing.T) {
	files, err := filepath.Glob("testdata/script/*.txt")
	fatalIfErr(t, err)
	if len(files) == 0 {
		t.Fatal("no scripts in testdata/script")
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".txt"), func(t *testing.T) {
			data, err := os.ReadFile(file)
			fatalIfErr(t, err)
			synctest.Test(t, func(t *testing.T) {
				s := newScript(t)
				s.strict = true
				for i, line := range strings.Split(string(data), "\n") {
					if _, err := s.step(line); err != nil {
						t.Fatalf("%s:%d: %s\n\t%v", file, i+1, strings.TrimSpace(line), err)
					}
				}
				if err := s.end(); err != nil {
					t.Fatalf("%s: %v", file, err)
				}
			})
		})
	}
}

// TestScriptExplore generates random scripts exercising log growth, checkpoint
// submissions, valid and invalid uploads, restarts, and injected store/read-API
// faults. Every step still runs the full response and state-invariant checks,
// and after clearing faults the mirror must converge to the full log.
//
// On failure, it prints the failing seed (reproducible with -explore-seed) and
// the executed transcript formatted as a testdata/script file.
//
// About one in four runs enables a second witness sharing the same stores,
// occasionally interleaving its requests right before the first witness's store
// operations.
//
// By default it runs one script from a random seed; -explore=N runs N
// consecutive seeds, and -v logs each transcript. -explore-parallel mixes in
// concurrent "parallel:" steps (non-deterministic across runs; intended for
// -race).
func TestScriptExplore(t *testing.T) {
	first := *exploreSeed
	if first == 0 {
		first = mathrand.Uint64N(1 << 62)
	}
	for i := range *exploreScripts {
		seed := first + uint64(i)
		synctest.Test(t, func(t *testing.T) {
			s := newScript(t)
			r := mathrand.New(mathrand.NewPCG(seed, 0))
			var steps []string
			run := func(line string) bool {
				got, err := s.step(line)
				steps = append(steps, cmp.Or(got, line))
				if err != nil {
					t.Errorf("-explore-seed=%d: %v\n%s", seed, err, strings.Join(steps, "\n"))
				}
				return err == nil
			}
			for _, line := range exploreSetups[r.IntN(len(exploreSetups))] {
				if !run(line) {
					return
				}
			}
			// Start the initial witness instance.
			if !run("restart") {
				return
			}
			// Skip two-witness mode for fully prunable logs, since two mirrors
			// can legitimately pick different start indices, which the single
			// l.start invariant check does not track.
			if r.IntN(4) == 0 && s.logs[0].minIndex != math.MaxInt64 {
				s.idle = s.newProcess()
			}
			for len(steps) < 40 {
				if !run(s.exploreStep(r)) {
					return
				}
			}
			// Clear faults and verify the mirror can converge to the full log.
			s.faults = nil
			end := []string{"publish", "add-logs", "converge"}
			if s.down {
				end = slices.Insert(end, 0, "restart")
			}
			if s.idle != nil {
				if s.idle.down {
					end = append(end, "other: restart")
				}
				end = append(end, "other: add-logs", "other: converge")
			}
			for _, line := range end {
				if !run(line) {
					return
				}
			}
			if testing.Verbose() {
				t.Logf("-explore-seed=%d:\n%s", seed, strings.Join(steps, "\n"))
			}
		})
		if t.Failed() {
			return
		}
	}
}

var (
	exploreScripts  = flag.Int("explore", 1, "number of random scripts TestScriptExplore runs")
	exploreSeed     = flag.Uint64("explore-seed", 0, "seed of the first random script, or 0 for a random seed")
	exploreParallel = flag.Bool("explore-parallel", false, "make some steps of the random scripts parallel steps")
)

// exploreSetups are initial step prefixes chosen at random by TestScriptExplore.
var exploreSetups = [][]string{
	nil,
	nil,
	{"witness no-witness-keys"},
	{"log testlog min-index=600", "grow 700", "publish"},
	{"log testlog min-index=600", "grow 700", "publish 300"},
	{"log testlog min-index=max", "grow 300", "publish"},
	{"log testlog min-index=max"},
	{"log testlog min-index=66000", "grow 66100", "publish"},
	{"grow 600"},
}

// exploreStep picks the next random step for TestScriptExplore, wrapping it in
// "other:", "at", or "parallel:" when applicable.
func (s *script) exploreStep(r *mathrand.Rand) string {
	// request returns a step valid inside "parallel:" or "at".
	request := func() string {
		for {
			step := s.randomStep(r)
			if name, _, _ := strings.Cut(step, " "); slices.Contains(parallelSteps, name) {
				return step
			}
		}
	}
	other := func() string {
		s.process, s.idle = s.idle, s.process
		defer func() { s.process, s.idle = s.idle, s.process }()
		if s.w == nil || s.down {
			return "other: restart"
		}
		return "other: " + request()
	}
	if s.idle != nil && r.IntN(3) == 0 {
		return other()
	}
	step := s.randomStep(r)
	switch f := strings.Fields(step); {
	case *exploreParallel && !s.down && slices.Contains(parallelSteps, f[0]) && r.IntN(3) == 0:
		step = "parallel: " + step
		for range 1 + r.IntN(2) {
			step += " | " + request()
		}
	case !*exploreParallel && s.idle != nil && f[0] == "fail" && r.IntN(2) == 0:
		// Interleave the second witness right before this store operation.
		step = fmt.Sprintf("at %s %s: %s", f[1], f[2], other())
	}
	return step
}

// randomStep picks a single random step against the active witness.
func (s *script) randomStep(r *mathrand.Rand) string {
	l := s.logs[0]
	if s.down {
		return "restart"
	}
	if known, _ := s.known(l); !known {
		return "add-logs"
	}
	m, err := s.sizes(l)
	fatalIfErr(s.t, err)
	pick := func(sizes ...int64) int64 { return max(sizes[r.IntN(len(sizes))], 0) }
	oneOf := func(steps ...string) string { return steps[r.IntN(len(steps))] }
	size := int64(len(l.entries))
	if m["next"] == -1 && r.IntN(3) == 0 {
		return oneOf("publish", "add-logs", "add-logs")
	}
	switch n := r.IntN(100); {
	case n < 10:
		return fmt.Sprintf("grow %d", pick(1, 100, 300, 600))
	case n < 24:
		return "add-checkpoint"
	case n < 28:
		// Invalid or stale add-checkpoint requests.
		bad := []string{"wrong-key", "unsigned", "extension", "extra-proof", "forged-cosignature",
			fmt.Sprintf("0 %d", size), fmt.Sprintf("%d %d", pick(m["head"]), max(pick(m["head"]), size))}
		if l.witnessed > 0 {
			bad = append(bad, "bad-root")
		}
		if 0 < l.witnessed && l.witnessed < size {
			bad = append(bad, "bad-proof", "no-proof")
		}
		if m["head"] > 0 {
			// Only submit a fork once a head exists; otherwise a fork is a
			// valid initial checkpoint.
			bad = append(bad, fmt.Sprintf("0 %d fork", size))
		}
		if view := m["view"]; view < size {
			// Exercise a stale witness attempting an update from its cached head.
			bad = append(bad, fmt.Sprintf("%d %d", view, pick(size, (view+size)/2)))
		}
		return "add-checkpoint " + oneOf(bad...)
	case n < 33:
		return oneOf("restart", "restart", "restart", "restart no-logs")
	case n < 36:
		return "sleep 1m"
	case n < 40:
		// Publish the latest checkpoint, an older one, or re-run add-logs.
		return oneOf("publish", "add-logs", fmt.Sprintf("publish %d", pick(size, size/2)))
	case n < 46:
		with := oneOf("witness", "mirror")
		if end, ok := l.last[with]; ok && end > 0 {
			// Request a single-leaf or full-package subtree cosignature.
			width := pick(1, 256)
			start := r.Int64N(end) / width * width
			if start+width <= end {
				return fmt.Sprintf("sign-subtree %d %d with=%s%s", start, start+width, with, oneOf("", "", "", " wrong-hash"))
			}
		}
	case n < 58 && len(s.faults) == 0:
		return "fail " + oneOf("upload mirror-checkpoint", "upload checkpoint", "upload tile", "fetch tile",
			"replace mirror-row", "replace mirror-row after", "fetch mirror-row",
			"replace head-row", "replace head-row after", "fetch head-row",
			"fetch config-row", "replace config-row", "replace config-row after", "fetch key-row",
			"serve log-checkpoint", "serve log-checkpoint corrupt", "serve log-tile", "serve log-tile corrupt")
	}

	// Pick an add-entries upload ending at the full log, a known checkpoint, or
	// a saved ticket's checkpoint, starting at nextEntry or a stale offset.
	end := pick(size, m["head"], m["pending"], m["mirror"])
	var opts string
	if names := slices.Sorted(maps.Keys(s.ticketSizes)); len(names) != 0 && r.IntN(3) == 0 {
		name := names[r.IntN(len(names))]
		end, opts = s.ticketSizes[name], " ticket="+name
		if r.IntN(8) == 0 {
			opts += " tampered"
		}
	}
	start := min(end, pick(m["next"], m["next"], m["next"], m["mirror"], m["next"]-m["next"]%256, 0, end))
	if start < end && r.IntN(3) == 0 {
		opts += fmt.Sprintf(" packages=%d", 1+r.IntN(2))
		opts += oneOf("", "", "", "", " cut=entries", " cut=entries", " corrupt=entry", " corrupt=proof", " gzip")
	}
	return fmt.Sprintf("add-entries %d %d%s", start, end, opts)
}

// script holds the state of an executing test script.
type script struct {
	t *testing.T

	// strict requires every request to specify "->" and every armed fault to
	// trigger before the script ends (enabled for TestScript, off for explore).
	strict bool

	// Key overrides applied to subsequent Witness instances.
	noMirror, noWitnessKeys bool
	keys                    *testKeys
	backend                 *scriptBackend
	rows                    *memLockBackend
	logs                    []*scriptLog

	// Active witness process. idle is the second witness for "other:" steps,
	// initialized lazily on first use.
	*process
	idle *process

	// mu serializes script execution and is released while calling into Witness.
	// During a "parallel:" step, barrier synchronizes goroutines right before
	// they call into Witness.
	mu       sync.Mutex
	parallel bool
	barrier  func()

	tickets     map[string][]byte
	ticketSizes map[string]int64 // pending size of auto-saved tickets (used by explore)
	hooks       []*hook          // pending "at commit:" / "at package:" hooks
	hookErr     error            // first error returned by a hook

	// Fields below are accessed from store wrappers on arbitrary goroutines.
	storeMu   sync.Mutex
	faults    []*fault     // armed faults and "at OP TARGET:" hooks
	hits      atomic.Int64 // count of triggered fail faults
	rowWrites atomic.Int64 // total LockBackend Create/Replace calls across both witnesses
	inCheck   atomic.Bool  // disables fault injection while the harness reads stores
}

// process represents one Witness instance and its per-process tracking state.
type process struct {
	// w is nil until the first non-configuration step. When down is true, the
	// last restart failed and w holds the previous instance (or a dummy Config
	// holder so checks can inspect store keys).
	w       *Witness
	down    bool
	lock    *scriptLock
	sawNext map[*scriptLog]bool // logs that had nextEntry != -1 after the previous step
}

// scriptLog holds a test log's entries, list configuration, mock read-API
// state, and monotonic cosignature history.
type scriptLog struct {
	*testMirrorLog
	name string

	// Current log-list entry passed to AddLogs.
	unknown    bool // omitted from the list
	unmirrored bool
	minIndex   int64
	wrongKey   bool // listed with otherKey
	badKey     bool // listed with an unparseable vkey

	// Alternate key pair for the same origin, used for wrong-key tests.
	otherSigner note.Signer
	otherKey    string
	addedKey    string // vkey first accepted by the witness for this log

	// Mock c2sp.org/tlog-tiles read API state. served is -1 until published.
	// servedAs redirects this log's URL to serve another log's data.
	served         int64
	servedWrongKey bool
	servedAs       *scriptLog
	fetched        []string // paths requested since the last "fetched" step

	witnessed          int64            // last tree size accepted by add-checkpoint
	seen               map[string]int64 // monotonic high-water marks for store sizes
	publishedTimestamp int64
	start              int64 // initial nextEntry chosen when mirroring started
	// Recorded cosignature lines from responses, keyed by "ed25519", "witness",
	// or "mirror". largest/largestAt enforce non-decreasing size over time.
	sigs      map[string]map[int64]string
	last      map[string]int64
	largest   map[string]int64
	largestAt map[string]time.Time
}

// fault is either a one-shot failure ("fail") or an intercepting "other:" step
// ("at OP TARGET:") attached to a store or read-API operation.
type fault struct {
	op, target     string
	after, corrupt bool
	step           []string
}

// hook is a step injected into add-entries by "at commit:" or "at package:".
type hook struct {
	point string // "commit" or "package"
	start int64  // package start offset (for "package")
	step  []string
}

var errInjected = errors.New("failure injected by the script")

// errScriptPanic is the sentinel panic value used by "at ...: panic".
var errScriptPanic = errors.New("panic injected by the script")

func newScript(t *testing.T) *script {
	s := &script{t: t, tickets: make(map[string][]byte), ticketSizes: make(map[string]int64)}
	s.backend = &scriptBackend{memBackend: newMemBackend(), s: s}
	s.rows = newMemLockBackend()
	s.process = s.newProcess()
	testingOnlyBeforeAddEntriesCommit = func() { s.runHook("commit", 0) }
	testingOnlyBeforeAddEntriesPackage = func(start int64) { s.runHook("package", start) }
	client := logClient
	logClient = &http.Client{Transport: s, Timeout: client.Timeout}
	t.Cleanup(func() {
		testingOnlyBeforeAddEntriesCommit = nil
		testingOnlyBeforeAddEntriesPackage = nil
		logClient = client
	})
	return s
}

func (s *script) newProcess() *process {
	return &process{sawNext: make(map[*scriptLog]bool),
		lock: &scriptLock{memLockBackend: s.rows, s: s, seen: make(map[[sha256.Size]byte][]byte)}}
}

// step executes one script line and then checks all post-step invariants. For
// HTTP requests, it returns the step formatted with its observed response.
func (s *script) step(line string) (string, error) {
	line, _, _ = strings.Cut(line, "#")
	f := strings.Fields(line)
	if len(f) == 0 {
		return "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	got, err := s.exec(f)
	if err != nil {
		return got, err
	}
	if err := s.hookErr; err != nil {
		s.hookErr = nil
		return got, err
	}
	if len(s.hooks) != 0 && (f[0] == "add-entries" || f[0] == "add-checkpoint") {
		return got, fmt.Errorf("the request never got to %q", strings.Join(s.hooks[0].step, " "))
	}
	return got, s.check()
}

// end checks at script completion that no hooks or (in strict mode) faults went
// unused.
func (s *script) end() error {
	if len(s.hooks) != 0 {
		return fmt.Errorf("no request ran %q", strings.Join(s.hooks[0].step, " "))
	}
	if f := s.faults; s.strict && len(f) != 0 && f[0].step != nil {
		return fmt.Errorf("nothing got to %s %s, to run %q", f[0].op, f[0].target, strings.Join(f[0].step, " "))
	} else if s.strict && len(f) != 0 {
		return fmt.Errorf("nothing hit the failure of %s %s", f[0].op, f[0].target)
	}
	return nil
}

// call invokes f (a call into Witness) with s.mu released. During a
// "parallel:" step, it waits at the barrier until every goroutine reaches call.
func (s *script) call(f func()) {
	barrier := s.barrier
	s.mu.Unlock()
	defer s.mu.Lock()
	if barrier != nil {
		barrier()
	}
	f()
}

// other runs f against the second witness, swapping s.process and s.idle.
func (s *script) other(f []string) (string, error) {
	if len(f) == 0 || s.parallel {
		return "", errors.New(`usage: "other: STEP", and not in a parallel step`)
	}
	if s.idle == nil {
		s.idle = s.newProcess()
	}
	s.process, s.idle = s.idle, s.process
	defer func() { s.process, s.idle = s.idle, s.process }()
	got, err := s.exec(f)
	if got != "" {
		got = "other: " + got
	}
	return got, err
}

// parallelSteps lists the commands allowed inside "parallel:".
var parallelSteps = []string{"add-checkpoint", "add-entries", "sign-subtree", "add-logs"}

// runParallel executes "|"-separated steps concurrently in separate goroutines.
func (s *script) runParallel(f []string) (string, error) {
	var steps [][]string
	for step := range slices.Chunk(f, 1) {
		if len(steps) == 0 || step[0] == "|" {
			steps = append(steps, nil)
		}
		if step[0] != "|" {
			steps[len(steps)-1] = append(steps[len(steps)-1], step[0])
		}
	}
	for _, step := range steps {
		if len(step) == 0 || !slices.Contains(parallelSteps, step[0]) {
			return "", fmt.Errorf("usage: parallel: STEP | STEP..., with steps of %q", parallelSteps)
		}
	}
	if s.w == nil {
		if err := s.start(); err != nil {
			return "", err
		}
	}
	if s.down || len(s.hooks) != 0 || slices.ContainsFunc(s.faults, func(f *fault) bool { return f.step != nil }) {
		return "", errors.New("a parallel step needs a witness, and no at step waiting")
	}

	// Release all goroutines once each reaches s.call (or exits before calling).
	ready, release := make(chan struct{}, 2*len(steps)), make(chan struct{})
	s.parallel, s.barrier = true, func() {
		select {
		case ready <- struct{}{}:
		default:
		}
		<-release
	}
	got, errs := make([]string, len(steps)), make([]error, len(steps))
	var wg sync.WaitGroup
	s.mu.Unlock()
	for i, step := range steps {
		wg.Go(func() {
			defer func() { ready <- struct{}{} }()
			s.mu.Lock()
			defer s.mu.Unlock()
			got[i], errs[i] = s.exec(step)
			got[i] = cmp.Or(got[i], strings.Join(step, " "))
		})
	}
	for range steps {
		<-ready
	}
	close(release)
	wg.Wait()
	s.mu.Lock()
	s.parallel, s.barrier = false, nil
	return "parallel: " + strings.Join(got, " | "), cmpOr(errs...)
}

// excuse captures the current fault and cross-witness write state and returns a
// predicate reporting whether an error (such as 500 or failed startup) is
// explained by an injected fault or a stale row modified by the other witness.
func (s *script) excuse() func() bool {
	hits, stale, lock := s.hits.Load(), s.stale(), s.lock
	foreign := lock.foreign()
	return func() bool { return s.hits.Load() != hits || stale || lock.foreign() != foreign }
}

// stale reports whether the other witness has modified any row since this
// witness last read or wrote it.
func (s *script) stale() bool {
	return s.idle != nil && s.lock.stale()
}

// exec dispatches a single tokenized step without running post-step checks.
func (s *script) exec(f []string) (string, error) {
	switch f[0] {
	case "at":
		return "", s.at(f)
	case "other:":
		return s.other(f[1:])
	case "parallel:":
		return s.runParallel(f[1:])
	}
	c, err := parseCommand(f)
	if err != nil {
		return "", err
	}
	switch c.name {
	case "witness":
		s.noMirror, s.noWitnessKeys = c.flag("no-mirror"), c.flag("no-witness-keys")
		return "", c.done()
	case "log":
		if len(c.args) != 1 {
			return "", errors.New("usage: log NAME [unmirrored] [unknown] [min-index=N] [wrong-key] [bad-key]")
		}
		l := s.findLog(c.args[0])
		if l == nil {
			l = s.newLog(c.args[0])
		}
		l.unmirrored, l.unknown = c.flag("unmirrored"), c.flag("unknown")
		l.wrongKey, l.badKey = c.flag("wrong-key"), c.flag("bad-key")
		l.minIndex = 0
		if v, ok := c.opt("min-index"); ok {
			var err error
			if l.minIndex, err = strconv.ParseInt(v, 10, 64); v == "max" {
				l.minIndex = math.MaxInt64
			} else if err != nil {
				return "", err
			}
		}
		return "", c.done()
	case "grow":
		l, err := s.log(c)
		if err != nil || len(c.nums) != 1 {
			return "", cmpOr(err, errors.New("usage: grow N"))
		}
		l.grow(s.t, int(c.nums[0]))
		return "", c.done()
	case "publish":
		l, err := s.log(c)
		if err != nil || len(c.nums) > 1 {
			return "", cmpOr(err, errors.New("usage: publish [N] [wrong-key] [as=NAME]"))
		}
		l.served = int64(len(l.entries))
		if len(c.nums) == 1 {
			l.served = c.nums[0]
		}
		if l.served > int64(len(l.entries)) {
			return "", fmt.Errorf("the log has %d entries", len(l.entries))
		}
		l.servedWrongKey, l.servedAs = c.flag("wrong-key"), nil
		if name, ok := c.opt("as"); ok {
			if l.servedAs = s.findLog(name); l.servedAs == nil {
				return "", fmt.Errorf("no log %q", name)
			}
		}
		return "", c.done()
	case "fail":
		if len(c.args) != 2 {
			return "", errors.New("usage: fail OP TARGET [after] [corrupt]")
		}
		s.storeMu.Lock()
		s.faults = append(s.faults, &fault{op: c.args[0], target: c.args[1], after: c.flag("after"), corrupt: c.flag("corrupt")})
		s.storeMu.Unlock()
		return "", c.done()
	}
	if s.w == nil && c.name != "restart" {
		if err := s.start(); err != nil {
			return "", err
		}
	}
	if s.down && !slices.Contains([]string{"restart", "sleep", "fetched"}, c.name) {
		return "", errors.New("the witness didn't start, and the step needs one")
	}
	switch c.name {
	case "fetched":
		l, err := s.log(c)
		if err != nil {
			return "", err
		}
		s.storeMu.Lock()
		fetched := l.fetched
		l.fetched = nil
		s.storeMu.Unlock()
		for _, path := range c.args {
			not := strings.HasPrefix(path, "!")
			switch path = strings.TrimPrefix(path, "!"); {
			case path == "none" && len(fetched) != 0:
			case path != "none" && slices.Contains(fetched, path) == not:
			default:
				continue
			}
			return "", fmt.Errorf("the witness fetched %q", fetched)
		}
		return "", c.done()
	case "sleep":
		d, err := time.ParseDuration(strings.Join(c.args, ""))
		if err != nil {
			return "", err
		}
		time.Sleep(d)
		return "", c.done()
	case "restart":
		startErr, err := s.restart(!c.flag("no-logs"))
		if err != nil {
			return "", err
		}
		got := strings.Join(c.words, " ")
		if startErr != nil {
			got += " -> error"
		}
		switch {
		case startErr == nil && c.want != nil:
			return got, errors.New("the witness started")
		case startErr != nil && (s.strict || c.want != nil) && !slices.Equal(c.want, []string{"error"}):
			return got, fmt.Errorf("the witness didn't start: %w", startErr)
		}
		return got, c.done()
	case "add-logs":
		return "", cmpOr(c.done(), s.addLogs())
	case "state":
		return "", s.state(c)
	case "converge":
		l, err := s.log(c)
		if err != nil {
			return "", err
		}
		return "", cmpOr(c.done(), s.converge(l))
	case "add-checkpoint", "add-entries", "sign-subtree":
		l, err := s.log(c)
		if err != nil {
			return "", err
		}
		var r *response
		switch c.name {
		case "add-checkpoint":
			r, err = s.addCheckpoint(l, c)
		case "add-entries":
			r, err = s.addEntries(l, c)
		case "sign-subtree":
			r, err = s.signSubtree(l, c)
		}
		if err != nil {
			return "", err
		}
		got, err := s.expect(c, r)
		return strings.Join(c.words, " ") + " -> " + got, cmpOr(err, c.done())
	}
	return "", fmt.Errorf("unknown step %q", c.name)
}

func cmpOr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// command is a parsed step of the form "name args... key=value... flag... -> want...".
type command struct {
	name  string
	words []string // tokens before "->"
	args  []string // positional arguments (non-options)
	nums  []int64  // parsed args if all are integers
	opts  map[string]string
	want  []string // tokens after "->", or nil if omitted
}

func parseCommand(f []string) (*command, error) {
	c := &command{name: f[0], opts: make(map[string]string)}
	c.words = f
	if i := slices.Index(f, "->"); i != -1 {
		c.words, c.want = f[:i], f[i+1:]
		if len(c.want) == 0 {
			return nil, errors.New("nothing after ->")
		}
	}
	for _, w := range c.words[1:] {
		k, v, isOpt := strings.Cut(w, "=")
		_, numErr := strconv.ParseInt(w, 10, 64)
		switch {
		case isOpt:
			c.opts[k] = v
		case numErr == nil || len(c.args) < commandArgs[c.name]:
			c.args = append(c.args, w)
		default:
			c.opts[w] = ""
		}
	}
	for _, a := range c.args {
		n, err := strconv.ParseInt(a, 10, 64)
		if err != nil {
			c.nums = nil
			break
		}
		c.nums = append(c.nums, n)
	}
	return c, nil
}

// commandArgs gives the number of non-numeric positional arguments each command
// takes before flags/options begin.
var commandArgs = map[string]int{"log": 1, "sleep": 1, "fail": 2, "fetched": math.MaxInt}

// flag consumes a boolean flag option and reports whether it was present.
func (c *command) flag(name string) bool {
	_, ok := c.opt(name)
	return ok
}

// opt consumes and returns a key=value option.
func (c *command) opt(name string) (string, bool) {
	v, ok := c.opts[name]
	delete(c.opts, name)
	return v, ok
}

// done returns an error if any unrecognized option was left unconsumed.
func (c *command) done() error {
	for k := range c.opts {
		return fmt.Errorf("%s has no option %q", c.name, k)
	}
	return nil
}

func (s *script) newLog(name string) *scriptLog {
	l := &scriptLog{testMirrorLog: newTestMirrorLog(s.t, "example.com/"+name), name: name,
		served: -1, seen: make(map[string]int64),
		sigs: make(map[string]map[int64]string), last: make(map[string]int64),
		largest: make(map[string]int64), largestAt: make(map[string]time.Time)}
	skey, vkey, err := note.GenerateKey(rand.Reader, l.origin)
	fatalIfErr(s.t, err)
	l.otherSigner, err = note.NewSigner(skey)
	fatalIfErr(s.t, err)
	l.otherKey = vkey
	s.logs = append(s.logs, l)
	return l
}

func (s *script) findLog(name string) *scriptLog {
	for _, l := range s.logs {
		if l.name == name {
			return l
		}
	}
	return nil
}

// log returns the log targeted by c (via log=NAME, or the first declared log).
func (s *script) log(c *command) (*scriptLog, error) {
	name, ok := c.opt("log")
	if !ok {
		if len(s.logs) == 0 {
			s.newLog("testlog")
		}
		return s.logs[0], nil
	}
	if l := s.findLog(name); l != nil {
		return l, nil
	}
	return nil, fmt.Errorf("no log %q", name)
}

// start lazily starts the initial witness on the first step that needs one.
func (s *script) start() error {
	startErr, err := s.restart(true)
	if startErr != nil {
		return fmt.Errorf("the witness didn't start: %w", startErr)
	}
	return err
}

func (s *script) newKeys() {
	if len(s.logs) == 0 {
		s.newLog("testlog")
	}
	s.keys = &testKeys{}
	newKey := func(name string) *torchwood.CosignatureSigner {
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		fatalIfErr(s.t, err)
		cs, err := torchwood.NewCosignatureSigner(name, k)
		fatalIfErr(s.t, err)
		return cs
	}
	_, k, err := ed25519.GenerateKey(rand.Reader)
	fatalIfErr(s.t, err)
	s.keys.ed25519, err = torchwood.NewCosignatureSigner("example.com/witness", k)
	fatalIfErr(s.t, err)
	s.keys.mldsa = newKey("example.com/witness")
	s.keys.mirror = newKey("example.com/mirror")
}

// restart replaces the active Witness with a fresh instance backed by the same
// stores, and calls AddLogs when addLogs is true. If NewWitness fails due to
// an injected fault, the error is returned in startErr and s.down is set until
// the next restart.
func (s *script) restart(addLogs bool) (startErr, err error) {
	if s.keys == nil {
		s.newKeys()
	}
	keys := *s.keys
	if s.noWitnessKeys {
		keys.ed25519, keys.mldsa = nil, nil
	}
	if s.noMirror {
		keys.mirror = nil
	}
	// Key setup happens outside fault injection, like operator provisioning.
	s.inCheck.Store(true)
	config := newConfigWithKeys(s.t, &keys, s.backend, s.lock)
	s.inCheck.Store(false)

	// Reset per-process tracking for the fresh instance.
	clear(s.sawNext)
	s.lock.forget()
	excused := s.excuse()
	var w *Witness
	s.call(func() { w, err = NewWitness(s.t.Context(), config) })
	if err != nil {
		s.down = true
		if s.w == nil {
			// Retain config so later checks can still compute LockBackend keys.
			s.w = &Witness{c: config}
		}
		if !excused() {
			return nil, fmt.Errorf("the witness didn't start, and the script did not cause it: %w", err)
		}
		return err, nil
	}
	s.w, s.down = w, false
	if addLogs {
		return nil, s.addLogs()
	}
	return nil, nil
}

// addLogs calls Witness.AddLogs with the current log list and, when no fault
// fired, verifies that valid logs were added and invalid ones skipped.
func (s *script) addLogs() error {
	var listed []*scriptLog
	var logs []Log
	for _, l := range s.logs {
		if l.unknown {
			continue
		}
		log := Log{Origin: l.origin, VKey: l.vkey, Mirror: !l.unmirrored && s.w.c.MirrorKey != nil,
			MinIndex: l.minIndex, Prefix: "http://log.example/" + l.name}
		if l.wrongKey {
			log.VKey = l.otherKey
		}
		if l.badKey {
			log.VKey = "not a key"
		}
		listed, logs = append(listed, l), append(logs, log)
	}
	mirrored := make(map[*scriptLog]bool)
	for _, l := range listed {
		_, mirrored[l] = s.known(l)
	}
	excused := s.excuse()
	var err error
	w := s.w
	s.call(func() { err = w.AddLogs(s.t.Context(), "script", logs) })
	if s.parallel {
		// Defer invariant checks until all parallel steps finish.
		return nil
	}
	for _, l := range listed {
		if _, mirrored := s.known(l); !mirrored {
			continue
		}
		m, err := s.sizes(l)
		if err != nil {
			return fmt.Errorf("after AddLogs, log %s: %w", l.name, err)
		}
		if err := s.observeStart(l, m); err != nil {
			return err
		}
	}
	if excused() {
		// A fault fired; AddLogs will be retried on the next log-list refresh.
		return nil
	}
	if err != nil {
		return fmt.Errorf("AddLogs failed, and the script did not cause it: %w", err)
	}
	for i, l := range listed {
		meta, ok := s.w.metaForOrigin(l.origin)
		if l.addedKey == "" {
			// New logs are added unless their vkey is invalid or their origin
			// collides with the witness's or mirror's cosigner name.
			if skip := l.badKey || slices.Contains(s.w.cosignerNames(), l.origin); ok == skip {
				return fmt.Errorf("log %s: the witness has the log: %v", l.name, ok)
			}
			if !ok {
				continue
			}
			l.addedKey = logs[i].VKey
		}
		if !ok || len(meta.Verifiers) != 1 || meta.Verifiers[0].vkey != l.addedKey {
			return fmt.Errorf("log %s: the witness does not have the key the log was added with", l.name)
		}
		// Entries listed with a mismatched key are skipped without enabling mirroring.
		_, now := s.known(l)
		if want := mirrored[l] || logs[i].Mirror && logs[i].VKey == l.addedKey; now != want {
			return fmt.Errorf("log %s: the witness mirrors the log: %v", l.name, now)
		}
	}
	return nil
}

// known reports whether the active witness knows l and is mirroring it.
func (s *script) known(l *scriptLog) (known, mirrored bool) {
	meta, ok := s.w.metaForOrigin(l.origin)
	return ok, ok && meta.Mirror && s.w.c.MirrorKey != nil
}

// logSigner returns the key the witness knows l under, or the alternate key
// when wrong is true.
func (l *scriptLog) logSigner(wrong bool) note.Signer {
	if wrong != (l.addedKey == l.otherKey) {
		return l.otherSigner
	}
	return l.signer
}

// RoundTrip implements the mock c2sp.org/tlog-tiles read API at
// http://log.example/<name>/... for startMirror.
func (s *script) RoundTrip(req *http.Request) (*http.Response, error) {
	respond := func(code int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: code, Status: http.StatusText(code), Request: req,
			Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	}
	name, path, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/"), "/")
	l := s.findLog(name)
	if l == nil || req.URL.Host != "log.example" {
		return nil, fmt.Errorf("no log at %s", req.URL)
	}
	s.storeMu.Lock()
	l.fetched = append(l.fetched, path)
	s.storeMu.Unlock()
	if l.servedAs != nil {
		l = l.servedAs
	}
	if l.served == -1 {
		return respond(http.StatusNotFound, nil)
	}
	var data []byte
	target := "log-tile"
	if path == "checkpoint" {
		target = "log-checkpoint"
		text := torchwood.Checkpoint{Origin: l.origin, Tree: tlog.Tree{N: l.served, Hash: l.treeHash(s.t, l.served)}}
		signer := l.signer
		if l.servedWrongKey {
			signer = l.otherSigner
		}
		var err error
		data, err = note.Sign(&note.Note{Text: text.String()}, signer)
		fatalIfErr(s.t, err)
	} else {
		tile, err := torchwood.ParseTilePath(path)
		if err != nil || tile.L < 0 {
			return respond(http.StatusNotFound, nil)
		}
		// Serve partial tiles up to the current width, but reject them once the
		// full 256-entry tile is available (matching c2sp.org/tlog-tiles).
		width := min(l.served>>(torchwood.TileHeight*tile.L)-tile.N*256, 256)
		if int64(tile.W) > width || tile.W < 256 && width == 256 {
			return respond(http.StatusNotFound, nil)
		}
		data, err = tlog.ReadTileData(tile, l.tree)
		fatalIfErr(s.t, err)
	}
	if f := s.hit("serve", target, path); f != nil && f.corrupt {
		data = bytes.Clone(data)
		data[len(data)-1] ^= 1
	} else if f != nil {
		return respond(http.StatusInternalServerError, nil)
	}
	return respond(http.StatusOK, data)
}

func (s *script) at(f []string) error {
	i := slices.IndexFunc(f, func(w string) bool { return strings.HasSuffix(w, ":") })
	if i == -1 || i == len(f)-1 {
		return errors.New(`usage: "at commit: STEP" or "at package START: STEP"`)
	}
	h := &hook{step: f[i+1:]}
	switch point := strings.TrimSuffix(strings.Join(f[1:i+1], " "), ":"); {
	case point == "commit":
		h.point = "commit"
	case strings.HasPrefix(point, "package "):
		h.point = "package"
		var err error
		if h.start, err = strconv.ParseInt(strings.TrimPrefix(point, "package "), 10, 64); err != nil {
			return err
		}
	default:
		op, target, ok := strings.Cut(point, " ")
		if !ok || h.step[0] != "other:" {
			return errors.New(`usage: "at commit: STEP", "at package START: STEP" or "at OP TARGET: other: STEP"`)
		}
		s.storeMu.Lock()
		s.faults = append(s.faults, &fault{op: op, target: target, step: h.step})
		s.storeMu.Unlock()
		return nil
	}
	if s.w == nil {
		if err := s.start(); err != nil {
			return err
		}
	}
	s.hooks = append(s.hooks, h)
	return nil
}

// runHook fires any matching "at commit:" / "at package:" hook inside add-entries.
func (s *script) runHook(point string, start int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, h := range s.hooks {
		if h.point != point || h.start != start {
			continue
		}
		s.hooks = slices.Delete(s.hooks, i, i+1)
		if len(h.step) == 1 && h.step[0] == "panic" {
			panic(errScriptPanic)
		}
		if _, err := s.exec(h.step); err != nil && s.hookErr == nil {
			s.hookErr = fmt.Errorf("at %s: %s: %w", point, strings.Join(h.step, " "), err)
		}
		return
	}
}

// response captures an HTTP response (or "panic") in script-assertion form.
type response struct {
	code   string
	vals   []string // "key=value" assertions
	ticket []byte
}

// expect verifies r against c.want and returns the formatted response string.
func (s *script) expect(c *command, r *response) (string, error) {
	got := strings.Join(append([]string{r.code}, r.vals...), " ")
	if c.want == nil {
		if s.strict && !s.parallel {
			return got, fmt.Errorf("got %q, and the step doesn't say what it requires", got)
		}
		if r.ticket != nil {
			name := fmt.Sprintf("t%d", len(s.tickets)+1)
			s.tickets[name] = r.ticket
			var size int64
			fmt.Sscanf(r.vals[0], "pending=%d", &size)
			s.ticketSizes[name] = size
			got += " ticket=" + name
		}
		return got, nil
	}
	if c.want[0] != r.code {
		return got, fmt.Errorf("got %q", got)
	}
	for _, w := range c.want[1:] {
		if name, ok := strings.CutPrefix(w, "ticket="); ok {
			if r.ticket == nil {
				return got, errors.New("the response has no ticket")
			}
			s.tickets[name] = r.ticket
			continue
		}
		if !slices.Contains(r.vals, w) {
			return got, fmt.Errorf("got %q", got)
		}
	}
	return got, nil
}

// serve dispatches a POST request to the active witness. It returns nil if an
// injected "panic" hook aborted the handler.
func (s *script) serve(path string, body []byte, header ...string) (rec *httptest.ResponseRecorder, err error) {
	req := httptest.NewRequest("POST", path, bytes.NewReader(body))
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	excused := s.excuse()
	rec = httptest.NewRecorder()
	handler := s.w.Handler()
	func() {
		defer func() {
			if e := recover(); e == errScriptPanic {
				rec = nil
			} else if e != nil {
				panic(e)
			}
		}()
		s.call(func() { handler.ServeHTTP(rec, req) })
	}()
	if rec != nil && rec.Code == http.StatusInternalServerError && !excused() {
		return nil, fmt.Errorf("got a 500 that the script did not cause: %s", brief(rec.Body.String()))
	}
	return rec, nil
}

func brief(s string) string {
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return strconv.Quote(s)
}

func (s *script) addCheckpoint(l *scriptLog, c *command) (*response, error) {
	oldSize, newSize := l.witnessed, int64(len(l.entries))
	switch len(c.nums) {
	case 0:
	case 2:
		oldSize, newSize = c.nums[0], c.nums[1]
	default:
		return nil, errors.New("usage: add-checkpoint [OLD NEW]")
	}
	if oldSize > newSize || newSize > int64(len(l.entries)) {
		return nil, fmt.Errorf("the log has %d entries", len(l.entries))
	}

	src := l.testMirrorLog
	if c.flag("fork") {
		src = &testMirrorLog{origin: l.origin, signer: l.signer, tree: torchwood.NewHashReaderOverlay(0, nil)}
		for i, e := range l.entries[:newSize] {
			if i == 0 {
				e = []byte("this entry is not in the log")
			}
			fatalIfErr(s.t, src.tree.AppendRecordHash(tlog.RecordHash(e)))
		}
	}
	// invalid tracks whether the witness is required to reject this request.
	var invalid bool
	var proof tlog.TreeProof
	if oldSize > 0 {
		var err error
		proof, err = tlog.ProveTree(newSize, oldSize, src.tree)
		fatalIfErr(s.t, err)
	}
	if c.flag("bad-proof") {
		if len(proof) == 0 {
			return nil, errors.New("the proof is empty")
		}
		proof[0][0] ^= 1
		invalid = true
	}
	if c.flag("no-proof") {
		invalid = invalid || len(proof) != 0
		proof = nil
	}
	if c.flag("extra-proof") {
		proof, invalid = append(proof, tlog.Hash{}), true
	}
	body := fmt.Sprintf("old %d\n", oldSize)
	for _, h := range proof {
		body += h.String() + "\n"
	}
	tree := tlog.Tree{N: newSize, Hash: src.treeHash(s.t, newSize)}
	if c.flag("bad-root") {
		if oldSize == 0 && newSize > 0 {
			return nil, errors.New("the witness can't tell a bad root without a proof from an old size")
		}
		tree.Hash[0] ^= 1
		invalid = true
	}
	text := torchwood.Checkpoint{Origin: l.origin, Tree: tree}.String()
	if c.flag("extension") {
		text += "an extension line\n"
		invalid = true
	}
	wrongKey := c.flag("wrong-key")
	if c.flag("unsigned") {
		body += "\n" + text + "\n"
		invalid = true
	} else {
		signed, err := note.Sign(&note.Note{Text: text}, l.logSigner(wrongKey))
		fatalIfErr(s.t, err)
		body += "\n" + string(signed)
		invalid = invalid || wrongKey
	}
	if c.flag("forged-cosignature") {
		// Append a bogus signature line matching the witness's name and key hash.
		v := s.keys.ed25519.Verifier()
		sig := binary.BigEndian.AppendUint32(nil, v.KeyHash())
		sig = append(sig, make([]byte, ed25519.SignatureSize)...)
		body += "— " + v.Name() + " " + base64.StdEncoding.EncodeToString(sig) + "\n"
	}

	// A mirrored log with an empty view head must reject client add-checkpoint
	// requests until startMirror runs.
	started := s.started(l)
	var mustWait bool
	if _, mirrored := s.known(l); mirrored && !started {
		s.inCheck.Store(true)
		head, err := s.w.c.View.Head(context.Background(), l.origin)
		s.inCheck.Store(false)
		fatalIfErr(s.t, err)
		mustWait = head.N == 0
	}
	alone := s.alone()
	rec, err := s.serve("/add-checkpoint", []byte(body))
	if err != nil {
		return nil, err
	}
	r := &response{code: strconv.Itoa(rec.Code)}
	switch rec.Code {
	case http.StatusOK:
		// Under concurrency, startMirror may have finished while we waited.
		if invalid || mustWait && alone() {
			return nil, errors.New("the witness accepted a checkpoint it must not accept")
		}
		if err := s.checkWitnessSignatures(l, newSize, rec.Body.String()); err != nil {
			return nil, err
		}
		l.witnessed = newSize
	case http.StatusConflict:
		if got := rec.Header().Get("Content-Type"); got != "text/x.tlog.size" {
			return nil, fmt.Errorf("409 with Content-Type %q", got)
		}
		size, err := strconv.ParseInt(strings.TrimSuffix(rec.Body.String(), "\n"), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("409 with body %s", brief(rec.Body.String()))
		}
		r.vals = append(r.vals, fmt.Sprintf("size=%d", size))
		// Record the witness's current size so subsequent default add-checkpoint
		// steps prove consistency from it.
		l.witnessed = size
	case http.StatusServiceUnavailable:
		if started {
			return nil, errors.New("503 from a mirror that started")
		}
	}
	return r, nil
}

// alone returns a predicate reporting whether no parallel step or other-witness
// store write occurred since alone was called.
func (s *script) alone() func() bool {
	lock := s.lock
	foreign := lock.foreign()
	return func() bool { return !s.parallel && lock.foreign() == foreign }
}

// started reports whether l's mirror has initialized nextEntry (after which
// 503 responses are forbidden).
func (s *script) started(l *scriptLog) bool {
	state, ok := s.w.stateForOrigin(l.origin)
	if !ok {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.nextEntry != -1
}

// checkWitnessSignatures verifies that a 200 add-checkpoint body contains
// exactly one current-timestamp cosignature per configured witness key (or is
// empty for a mirror-only witness).
func (s *script) checkWitnessSignatures(l *scriptLog, size int64, body string) error {
	var verifiers []note.Verifier
	for _, k := range s.w.c.WitnessKeys {
		verifiers = append(verifiers, k.Verifier())
	}
	if len(verifiers) == 0 {
		if body != "" {
			return fmt.Errorf("200 with body %s from a witness without keys", brief(body))
		}
		return nil
	}
	if err := s.checkSignatures(l, size, body, verifiers); err != nil {
		return err
	}
	for line := range strings.Lines(body) {
		sig, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[strings.LastIndex(line, " ")+1:]))
		name := "ed25519"
		if binary.BigEndian.Uint32(sig) == s.keys.mldsa.KeyHash() {
			name = "witness"
		}
		if err := l.keep(name, size, line); err != nil {
			return err
		}
	}
	return nil
}

// keep records a cosignature line for later sign-subtree steps and checks that
// the key never signs a smaller tree at a later timestamp.
func (l *scriptLog) keep(name string, size int64, line string) error {
	if at, ok := l.largestAt[name]; ok && size < l.largest[name] && time.Now().After(at) {
		return fmt.Errorf("the %s key signed size %d, after it signed size %d at an earlier time", name, size, l.largest[name])
	} else if !ok || size > l.largest[name] {
		l.largest[name], l.largestAt[name] = size, time.Now()
	}
	if l.sigs[name] == nil {
		l.sigs[name] = make(map[int64]string)
	}
	l.sigs[name][size] = line
	l.last[name] = size
	return nil
}

// checkSignatures verifies that body contains exactly one cosignature per
// verifier, valid over l's tree at size and stamped with time.Now().
func (s *script) checkSignatures(l *scriptLog, size int64, body string, verifiers []note.Verifier) error {
	text := torchwood.Checkpoint{Origin: l.origin, Tree: tlog.Tree{N: size, Hash: l.treeHash(s.t, size)}}.String()
	n, err := note.Open([]byte(text+"\n"+body), note.VerifierList(verifiers...))
	if err != nil {
		return fmt.Errorf("the signatures are not for the log at size %d: %v", size, err)
	}
	if len(n.UnverifiedSigs) != 0 || len(n.Sigs) != len(verifiers) || strings.Count(body, "\n") != len(verifiers) {
		return fmt.Errorf("want one signature from each of %d keys, got %s", len(verifiers), brief(body))
	}
	for _, sig := range n.Sigs {
		ts, err := torchwood.CosignatureTimestamp(sig)
		if err != nil {
			return err
		}
		if ts != time.Now().Unix() {
			return fmt.Errorf("cosignature from %s has timestamp %d, now is %d", sig.Name, ts, time.Now().Unix())
		}
	}
	return nil
}

func (s *script) addEntries(l *scriptLog, c *command) (*response, error) {
	if len(c.nums) != 2 || c.nums[0] > c.nums[1] || c.nums[1] > int64(len(l.entries)) {
		return nil, fmt.Errorf("usage: add-entries START END, and the log has %d entries", len(l.entries))
	}
	start, end := c.nums[0], c.nums[1]
	var ticket []byte
	if name, ok := c.opt("ticket"); ok {
		if ticket = bytes.Clone(s.tickets[name]); name == "garbage" {
			ticket = []byte("short")
		} else if ticket == nil {
			return nil, fmt.Errorf("no ticket %q", name)
		}
	}
	if c.flag("tampered") {
		ticket[len(ticket)/2] ^= 1
	}
	packages := 0
	if v, ok := c.opt("packages"); ok {
		var err error
		if packages, err = strconv.Atoi(v); err != nil || packages < 1 {
			return nil, fmt.Errorf("packages=%s", v)
		}
	}
	body := l.addEntriesBody(s.t, start, end, end, ticket, packages)
	headerLen := 1 + len(l.origin) + 8 + 8 + 2 + len(ticket)

	if place, ok := c.opt("cut"); ok {
		if len(body) == headerLen {
			return nil, errors.New("the request has no package to cut")
		}
		// Find where the last package starts and where its proof starts.
		first := start - start%256
		sent := (end + 255 - first) / 256
		if packages > 0 {
			sent = min(sent, int64(packages))
		}
		last := first + (sent-1)*256
		lastEnd := min(end, last+256)
		proof, err := torchwood.ProveSubtree(end, last, lastEnd, l.tree)
		fatalIfErr(s.t, err)
		proofStart := len(body) - 1 - sha256.Size*len(proof)
		packageStart := proofStart
		for _, e := range l.entries[max(start, last):lastEnd] {
			packageStart -= 2 + len(e)
		}
		switch place {
		case "all":
			body = body[:packageStart]
		case "entries":
			body = body[:packageStart+10]
		case "count":
			body = body[:proofStart]
		case "proof":
			if len(proof) == 0 {
				return nil, errors.New("the last package has no proof to cut")
			}
			body = body[:proofStart+1+sha256.Size/2]
		default:
			return nil, fmt.Errorf("cut=%s is not all, entries, count or proof", place)
		}
	}
	if part, ok := c.opt("corrupt"); ok {
		switch {
		case len(body) == headerLen:
			return nil, errors.New("the request has no package to corrupt")
		case part == "entry":
			body[headerLen+2] ^= 1
		case part == "proof":
			body[len(body)-1] ^= 1
		default:
			return nil, fmt.Errorf("corrupt=%s is not entry or proof", part)
		}
	}
	header := []string{"Content-Type", "application/octet-stream"}
	if c.flag("gzip") {
		buf := &bytes.Buffer{}
		gz := gzip.NewWriter(buf)
		gz.Write(body)
		fatalIfErr(s.t, gz.Close())
		body = buf.Bytes()
		header = append(header, "Content-Encoding", "gzip")
	}

	started := s.started(l)
	alone := s.alone()
	noReceipt := s.noReceipt(l, end)
	rec, err := s.serve("/add-entries", body, header...)
	if rec == nil {
		return &response{code: "panic"}, err
	}
	if got := rec.Header().Get("Accept-Encoding"); !strings.Contains(got, "gzip") {
		return nil, fmt.Errorf("the response has Accept-Encoding %q", got)
	}
	r := &response{code: strconv.Itoa(rec.Code)}
	switch rec.Code {
	case http.StatusOK:
		if err := s.checkSignatures(l, end, rec.Body.String(), []note.Verifier{s.w.c.MirrorKey.Verifier()}); err != nil {
			return nil, err
		}
		published, _ := s.backend.memBackend.Fetch(context.Background(), "mirror/"+OriginHash(l.origin)+"/checkpoint")
		if !bytes.Contains(published, []byte("\n"+rec.Body.String())) && alone() {
			return nil, errors.New("the cosignature of the response is not on the published mirror checkpoint")
		}
		if err := l.keep("mirror", end, rec.Body.String()); err != nil {
			return nil, err
		}
	case http.StatusUnprocessableEntity:
		// Track receipt-less 422s so scripts can assert "no-receipt".
		if strings.Contains(rec.Body.String(), errNoReceipt.Error()) {
			if !noReceipt && alone() {
				return nil, fmt.Errorf("422 for a missing receipt, and the pending checkpoint at size %d had one", end)
			}
			r.vals = append(r.vals, "no-receipt")
		}
	case http.StatusServiceUnavailable:
		if started {
			return nil, errors.New("503 from a mirror that started")
		}
	case http.StatusAccepted, http.StatusConflict:
		if got := rec.Header().Get("Content-Type"); got != "text/x.tlog.mirror-info" {
			return nil, fmt.Errorf("%d with Content-Type %q", rec.Code, got)
		}
		var pending, next int64
		var ticket string
		if n, err := fmt.Sscanf(rec.Body.String(), "%d\n%d\n%s\n", &pending, &next, &ticket); n != 3 || err != nil {
			return nil, fmt.Errorf("%d with body %s", rec.Code, brief(rec.Body.String()))
		}
		// A next entry ahead of the pending size would have the client retry
		// with upload_start greater than upload_end.
		if next > pending {
			return nil, fmt.Errorf("mirror-info has next entry %d ahead of the pending size %d", next, pending)
		}
		r.vals = append(r.vals, fmt.Sprintf("pending=%d", pending), fmt.Sprintf("next=%d", next))
		if r.ticket, err = base64.StdEncoding.DecodeString(ticket); err != nil {
			return nil, fmt.Errorf("mirror-info ticket: %v", err)
		}
	}
	return r, nil
}

func (s *script) signSubtree(l *scriptLog, c *command) (*response, error) {
	if len(c.nums) != 2 {
		return nil, errors.New("usage: sign-subtree START END")
	}
	start, end := c.nums[0], c.nums[1]
	with, _ := c.opt("with")
	names := strings.Split(cmp.Or(with, "witness"), "+")
	size := int64(len(l.entries))
	if i := slices.IndexFunc(names, func(name string) bool { return name != "log" }); i != -1 {
		size = l.last[names[i]]
	}
	if v, ok := c.opt("size"); ok {
		var err error
		if size, err = strconv.ParseInt(v, 10, 64); err != nil || size > int64(len(l.entries)) {
			return nil, fmt.Errorf("size=%s, and the log has %d entries", v, len(l.entries))
		}
	}

	// valid tracks whether sign-subtree must accept this request and sign with key.
	valid := len(names) == 1 && torchwood.ValidSubtree(start, end) && end <= size
	var key *torchwood.CosignatureSigner
	text := torchwood.Checkpoint{Origin: l.origin, Tree: tlog.Tree{N: size, Hash: l.treeHash(s.t, size)}}.String()
	sigs := "\n"
	for _, name := range names {
		switch name {
		case "log":
			signed, err := note.Sign(&note.Note{Text: text}, l.signer)
			fatalIfErr(s.t, err)
			sigs += strings.TrimPrefix(string(signed), text+"\n")
			valid = false
			continue
		case "ed25519":
			valid = false
		case "witness":
			key = s.keys.mldsa
			valid = valid && len(s.w.c.WitnessKeys) != 0
		case "mirror":
			key = s.keys.mirror
			valid = valid && s.w.c.MirrorKey != nil
		default:
			return nil, fmt.Errorf("with=%s is not a list of log, ed25519, witness and mirror", with)
		}
		line, ok := l.sigs[name][size]
		if !ok {
			return nil, fmt.Errorf("no response had a cosignature from %s for size %d", name, size)
		}
		sigs += line
	}

	var hash tlog.Hash
	var proof torchwood.SubtreeProof
	if torchwood.ValidSubtree(start, end) && end <= size {
		var err error
		hash, err = torchwood.SubtreeHash(start, end, l.tree)
		fatalIfErr(s.t, err)
		proof, err = torchwood.ProveSubtree(size, start, end, l.tree)
		fatalIfErr(s.t, err)
	}
	if c.flag("wrong-hash") {
		hash[0] ^= 1
		valid = false
	}
	if c.flag("bad-proof") {
		if len(proof) == 0 {
			return nil, errors.New("the proof is empty")
		}
		proof[0][0] ^= 1
		valid = false
	}
	body := fmt.Sprintf("subtree %d %d\n%s\n", start, end, hash)
	for _, h := range proof {
		body += h.String() + "\n"
	}
	body += "\n" + text + sigs

	rec, err := s.serve("/sign-subtree", []byte(body))
	if err != nil {
		return nil, err
	}
	if valid != (rec.Code == http.StatusOK) {
		return nil, fmt.Errorf("got %d %s, and the request is valid: %v", rec.Code, brief(rec.Body.String()), valid)
	}
	if valid {
		b64, ok := strings.CutSuffix(rec.Body.String(), "\n")
		sig, err := base64.StdEncoding.DecodeString(b64)
		if !ok || err != nil {
			return nil, fmt.Errorf("200 with body %s", brief(rec.Body.String()))
		}
		for _, k := range []*torchwood.CosignatureSigner{s.keys.mldsa, s.keys.mirror} {
			if k.Verifier().VerifySubtreeRaw(l.origin, start, end, hash, sig) != (k == key) {
				return nil, fmt.Errorf("the key %s verifies the subtree cosignature: %v", k.Name(), k != key)
			}
		}
	}
	return &response{code: strconv.Itoa(rec.Code)}, nil
}

// converge runs a c2sp.org/tlog-mirror client loop until the mirror checkpoint
// reaches the full log.
func (s *script) converge(l *scriptLog) error {
	size := int64(len(l.entries))
	// With two witnesses, a stale witness may return 409 (cached size), then
	// 500 (CAS failure triggering reload), then 409 (fresh size), then 200.
	tries := 2
	if s.idle != nil {
		tries = 4
	}
	submit := func() error {
		for range tries {
			c := &command{name: "add-checkpoint", opts: map[string]string{}}
			r, err := s.addCheckpoint(l, c)
			if err != nil {
				return err
			}
			switch r.code {
			case "200", "503":
				return nil
			case "409":
				// addCheckpoint updated l.witnessed to the returned size; retry.
			case "500":
			default:
				return fmt.Errorf("add-checkpoint got %q", r.code)
			}
		}
		return fmt.Errorf("add-checkpoint got no 200 in %d requests", tries)
	}
	// Start with an empty add-entries request to discover pending and nextEntry.
	start, end := int64(0), int64(0)
	for range 10 {
		c := &command{name: "add-entries", nums: []int64{start, end}, opts: map[string]string{}}
		r, err := s.addEntries(l, c)
		if err != nil {
			return err
		}
		switch r.code {
		case "200":
			if end == size {
				return nil
			}
			err = submit()
			start, end = end, size
		case "422":
			// Mirror has no signable pending checkpoint yet.
			err = submit()
		case "503":
			// Mirror hasn't started yet; submit checkpoint and refresh log list.
			err = cmpOr(submit(), s.addLogs())
		case "202", "409":
			var pending int64
			fmt.Sscanf(r.vals[0], "pending=%d", &pending)
			fmt.Sscanf(r.vals[1], "next=%d", &start)
			if pending != size {
				err = submit()
			}
			start, end = min(start, size), size
		case "500":
			// Transient fault or stale row; retry.
		default:
			return fmt.Errorf("add-entries %d %d got %q", start, end, r.code)
		}
		if err != nil {
			return err
		}
	}
	return errors.New("the mirror checkpoint is not the whole log after 10 add-entries requests")
}

// noReceipt reports whether l's pending checkpoint is at size end and lacks a
// View receipt.
func (s *script) noReceipt(l *scriptLog, end int64) bool {
	state, ok := s.w.stateForOrigin(l.origin)
	if !ok {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.pending != nil && state.pending.N == end && len(state.pending.Receipt) == 0
}

// sizes reads and validates all checkpoint/mirror sizes for l (using -1 for absent).
func (s *script) sizes(l *scriptLog) (map[string]int64, error) {
	s.inCheck.Store(true)
	defer s.inCheck.Store(false)
	ctx := context.Background()
	m := map[string]int64{"checkpoint": -1, "pending": -1, "receipt": -1, "next": -1, "mirror": -1, "published": -1}

	// Compare the witness's cached View head against the durable LockBackend row.
	// They must match unless the other witness modified the row.
	stale := s.stale()
	cached, err := s.w.c.View.Head(ctx, l.origin)
	if err != nil {
		return nil, err
	}
	view, err := signer.NewSoftware(s.rows).View(s.w.c.ID)
	if err != nil {
		return nil, err
	}
	head, err := view.Head(ctx, l.origin)
	if err != nil {
		return nil, err
	}
	m["head"], m["view"] = head.N, cached.N
	if head.Hash != l.treeHash(s.t, min(head.N, int64(len(l.entries)))) {
		return nil, fmt.Errorf("the head of the view at size %d is not a tree of the log", head.N)
	}
	if cached != head && (!stale || cached.N > head.N) {
		return nil, fmt.Errorf("the view has the head at size %d, and the row has it at size %d", cached.N, head.N)
	}

	witness := []note.Verifier{l.verifier(s.t)}
	for _, k := range s.w.c.WitnessKeys {
		witness = append(witness, k.Verifier())
	}
	if m["checkpoint"], _, err = s.openCheckpoint(l, s.backend.get(OriginHash(l.origin)+"/checkpoint"), witness); err != nil {
		return nil, fmt.Errorf("published witness checkpoint: %w", err)
	}
	if _, mirrored := s.known(l); !mirrored {
		return m, nil
	}

	row := s.lock.get(backendKeyForMirrorCheckpoint(s.w.c, l.origin))
	if m["mirror"], _, err = s.openCheckpoint(l, row, witness[:1]); err != nil {
		return nil, fmt.Errorf("mirror checkpoint row: %w", err)
	}
	mirror := []note.Verifier{l.verifier(s.t), s.w.c.MirrorKey.Verifier()}
	var ts int64
	if m["published"], ts, err = s.openCheckpoint(l, s.backend.get("mirror/"+OriginHash(l.origin)+"/checkpoint"), mirror); err != nil {
		return nil, fmt.Errorf("published mirror checkpoint: %w", err)
	}
	if ts < l.publishedTimestamp {
		return nil, fmt.Errorf("the published mirror cosignature went back in time, from %d to %d", l.publishedTimestamp, ts)
	}
	l.publishedTimestamp = ts

	state, _ := s.w.stateForOrigin(l.origin)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.pending != nil {
		m["pending"] = state.pending.N
		if state.pending.N > head.N || state.pending.Hash != l.treeHash(s.t, state.pending.N) {
			return nil, fmt.Errorf("the pending checkpoint at size %d is not a tree the view accepted", state.pending.N)
		}
		// A pending checkpoint lacks a receipt only when a loaded mirror
		// checkpoint is standing in for it while View's head is ahead (or, with
		// two witnesses, while this witness's cached view was behind).
		m["receipt"] = 1
		if len(state.pending.Receipt) == 0 {
			m["receipt"] = 0
			if state.pending != state.mirror {
				return nil, errors.New("the pending checkpoint has no receipt, and it is not the mirror checkpoint")
			}
			if state.pending.N == head.N && s.idle == nil {
				return nil, errors.New("the pending checkpoint has no receipt, and it is the head of the view")
			}
		}
	}
	m["next"] = state.nextEntry
	if state.mirror != nil && !bytes.Equal(state.mirror.Bytes, row) && !stale {
		return nil, errors.New("the mirror checkpoint in memory is not the mirror checkpoint row")
	}
	if state.mirror == nil && state.nextEntry != -1 {
		return nil, errors.New("the mirror started without loading the mirror checkpoint")
	}
	return m, nil
}

// openCheckpoint parses and verifies a stored checkpoint note, requiring
// exactly one signature from each verifier and a root matching l. Returns -1
// if data is empty, along with the last cosignature's timestamp when present.
func (s *script) openCheckpoint(l *scriptLog, data []byte, verifiers []note.Verifier) (size, timestamp int64, err error) {
	if len(data) == 0 {
		return -1, 0, nil
	}
	n, err := note.Open(data, note.VerifierList(verifiers...))
	if err != nil {
		return 0, 0, err
	}
	if len(n.UnverifiedSigs) != 0 || len(n.Sigs) != len(verifiers) {
		return 0, 0, fmt.Errorf("want one signature from each of %d keys:\n%s", len(verifiers), brief(string(data)))
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return 0, 0, err
	}
	if c.Origin != l.origin || c.N > int64(len(l.entries)) || c.Hash != l.treeHash(s.t, c.N) {
		return 0, 0, fmt.Errorf("the checkpoint at size %d is not a tree of the log", c.N)
	}
	if len(verifiers) > 1 {
		timestamp, err = torchwood.CosignatureTimestamp(n.Sigs[len(n.Sigs)-1])
	}
	return c.N, timestamp, err
}

func (l *scriptLog) verifier(t *testing.T) note.Verifier {
	v, err := note.NewVerifier(l.vkey)
	fatalIfErr(t, err)
	return v
}

func (s *script) state(c *command) error {
	l, err := s.log(c)
	if err != nil {
		return err
	}
	m, err := s.sizes(l)
	if err != nil {
		return err
	}
	for k, want := range c.opts {
		got, ok := m[k]
		if !ok {
			return fmt.Errorf("state has no %q", k)
		}
		if g := strconv.FormatInt(got, 10); g != want && !(got == -1 && want == "none") {
			return fmt.Errorf("%s is %s", k, strings.Replace(g, "-1", "none", 1))
		}
	}
	return nil
}

// check verifies all post-step invariants for every known log (on both
// witnesses when two-witness mode is active):
//
//   - View heads, stored checkpoints, and pending checkpoints match l's tree
//     and carry the exact expected signatures (see [script.sizes]).
//   - Sizes never decrease: head, mirror row, and published checkpoints.
//   - Ordering holds: checkpoint <= head, mirror <= head, published <= mirror,
//     mirror <= next <= pending.
//   - The bucket contains all tiles required to serve both the mirror row and
//     the published mirror checkpoint (except tiles ending before l.start),
//     plus all entry data up to nextEntry.
//   - A new mirror starts at minIndex rounded down to a 256-entry boundary, and
//     any log with a mirror checkpoint has nextEntry != -1.
//   - Pending checkpoints always carry a receipt, except when a loaded mirror
//     checkpoint stands in for pending while View's head has moved past it.
//   - Before any fault triggers (in single-witness mode), nothing lags behind:
//     a receipt-bearing pending checkpoint and published witness checkpoint
//     equal head, and the published mirror checkpoint equals the mirror row.
//
// With two witnesses, LockBackend rows stay monotonic and ordered, while
// published checkpoints can be overwritten by a stale witness and a stale
// witness's in-memory nextEntry can trail the mirror row.
func (s *script) check() error {
	err := s.checkProcess()
	if err == nil && s.idle != nil {
		s.process, s.idle = s.idle, s.process
		if err = s.checkProcess(); err != nil {
			err = fmt.Errorf("the second witness: %w", err)
		}
		s.process, s.idle = s.idle, s.process
	}
	return err
}

func (s *script) checkProcess() error {
	if s.w == nil || s.down {
		return nil
	}
	for _, l := range s.logs {
		if known, _ := s.known(l); !known {
			continue
		}
		if err := s.checkLog(l); err != nil {
			return fmt.Errorf("after the step, log %s: %w", l.name, err)
		}
	}
	return nil
}

func (s *script) checkLog(l *scriptLog) error {
	stale := s.stale()
	m, err := s.sizes(l)
	if err != nil {
		return err
	}
	_, mirrored := s.known(l)
	if err := s.observeStart(l, m); err != nil {
		return err
	}
	if m["mirror"] != -1 && m["next"] == -1 && !stale {
		return errors.New("the log has a mirror checkpoint, and no next entry")
	}
	for _, name := range []string{"head", "checkpoint", "mirror", "published"} {
		if !mirrored && (name == "mirror" || name == "published") {
			continue
		}
		// In two-witness mode, a stale witness can re-publish its older
		// checkpoint over a newer one written by the other witness.
		published := name == "checkpoint" || name == "published"
		if seen, ok := l.seen[name]; ok && m[name] < seen && !(published && s.idle != nil) {
			return fmt.Errorf("%s went back from %d to %d", name, seen, m[name])
		}
		l.seen[name] = m[name]
	}
	for _, order := range [][2]string{{"checkpoint", "head"}, {"mirror", "head"},
		{"published", "mirror"}, {"mirror", "next"}, {"next", "pending"}} {
		a, b := m[order[0]], m[order[1]]
		// nextEntry and pending are in-memory only, so skip comparisons when
		// absent (-1) after a restart.
		if a > b && (b != -1 || order[1] == "mirror") && !(stale && order[1] == "next") {
			return fmt.Errorf("%s is at %d, ahead of %s at %d", order[0], a, order[1], b)
		}
	}
	if s.hits.Load() == 0 && s.idle == nil {
		if m["receipt"] == 1 && m["pending"] != m["head"] {
			return fmt.Errorf("the pending checkpoint is at %d, behind the head at %d", m["pending"], m["head"])
		}
		if m["checkpoint"] != -1 && m["checkpoint"] != m["head"] {
			return fmt.Errorf("the published witness checkpoint is at %d, behind the head at %d", m["checkpoint"], m["head"])
		}
		if m["published"] != m["mirror"] {
			return fmt.Errorf("the published mirror checkpoint is at %d, behind the row at %d", m["published"], m["mirror"])
		}
	}
	for _, size := range []int64{m["published"], m["mirror"]} {
		if err := s.checkTiles(l, size); err != nil {
			return err
		}
	}
	return s.checkEntries(l, max(m["mirror"], l.start), m["next"])
}

// observeStart detects when a log without a mirror checkpoint first obtains a
// nextEntry, records it as l.start, and checks that it equals minIndex (or
// head.N for minIndex=max) rounded down to a 256-entry boundary.
func (s *script) observeStart(l *scriptLog, m map[string]int64) error {
	if !s.sawNext[l] && m["next"] != -1 && m["mirror"] == -1 {
		l.start = m["next"]
		from, to := l.minIndex, l.minIndex
		if l.minIndex == math.MaxInt64 {
			from, to = max(l.seen["head"], 0), m["head"]
		}
		if l.start < from-from%256 || l.start > to-to%256 || l.start%256 != 0 || l.start > m["head"] {
			return fmt.Errorf("log %s: the mirror started at %d, with the head at %d", l.name, l.start, m["head"])
		}
	}
	s.sawNext[l] = m["next"] != -1
	return nil
}

// checkTiles verifies that the bucket can serve l's tree at size per
// c2sp.org/tlog-tiles (accepting full tiles in place of partial ones, and
// skipping tiles that end at or before l.start).
func (s *script) checkTiles(l *scriptLog, size int64) error {
	prefix := "mirror/" + OriginHash(l.origin) + "/"
	fetch := func(tile tlog.Tile) ([]byte, error) {
		data := s.backend.get(prefix + torchwood.TilePath(tile))
		if data == nil && tile.W < 256 {
			tile.W = 256
			data = s.backend.get(prefix + torchwood.TilePath(tile))
		}
		if data == nil {
			return nil, fmt.Errorf("the tree of size %d needs tile %s", size, torchwood.TilePath(tile))
		}
		return data, nil
	}
	if size <= 0 {
		return nil
	}
	for _, tile := range tlog.NewTiles(torchwood.TileHeight, 0, size) {
		if end := (tile.N + 1) << (torchwood.TileHeight * (tile.L + 1)); end <= l.start {
			continue
		}
		want, err := tlog.ReadTileData(tile, l.tree)
		fatalIfErr(s.t, err)
		data, err := fetch(tile)
		if err != nil {
			return err
		}
		if len(data) < len(want) || !bytes.Equal(data[:len(want)], want) {
			return fmt.Errorf("tile %s is not the tile of the log", torchwood.TilePath(tile))
		}
	}
	for i := l.start / 256; i*256 < size; i++ {
		tile := tlog.Tile{H: torchwood.TileHeight, L: -1, N: i, W: int(min(256, size-i*256))}
		data, err := fetch(tile)
		if err != nil {
			return err
		}
		if err := l.checkDataTile(data, i, tile.W); err != nil {
			return err
		}
	}
	return nil
}

// checkEntries verifies that the bucket holds l's entries in [start, end)
// across data tiles of any sufficient width.
func (s *script) checkEntries(l *scriptLog, start, end int64) error {
	prefix := "mirror/" + OriginHash(l.origin) + "/"
	for i := start / 256; i*256 < end; i++ {
		need := int(min(256, end-i*256))
		var data []byte
		for w := 256; w >= need && data == nil; w-- {
			data = s.backend.get(prefix + torchwood.TilePath(tlog.Tile{H: torchwood.TileHeight, L: -1, N: i, W: w}))
		}
		if data == nil {
			return fmt.Errorf("the next entry is %d, and no data tile has entry %d", end, i*256+int64(need)-1)
		}
		if err := l.checkDataTile(data, i, need); err != nil {
			return err
		}
	}
	return nil
}

// checkDataTile verifies the first width entries of the gzipped data tile at index.
func (l *scriptLog) checkDataTile(data []byte, index int64, width int) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if data, err = io.ReadAll(gz); err != nil {
		return err
	}
	for j := range int64(width) {
		var entry []byte
		if entry, data, err = torchwood.ReadTileEntry(data); err != nil {
			return fmt.Errorf("data tile %d: %v", index, err)
		}
		if !bytes.Equal(entry, l.entries[index*256+j]) {
			return fmt.Errorf("entry %d in data tile %d is not the entry of the log", index*256+j, index)
		}
	}
	return nil
}

// hit consumes and returns the first armed fault matching (op, target, key),
// or nil if none matches. If the match is an "at OP TARGET:" hook rather than
// a failure, hit runs the hook synchronously and returns nil so the store
// operation proceeds normally.
func (s *script) hit(op, target, key string) *fault {
	if s.inCheck.Load() {
		return nil
	}
	s.storeMu.Lock()
	i := slices.IndexFunc(s.faults, func(f *fault) bool {
		return f.op == op && (f.target == target ||
			f.target == "tile" && strings.HasSuffix(target, "-tile") && op != "serve" ||
			strings.Contains(f.target, "/") && strings.HasSuffix(key, f.target))
	})
	if i == -1 {
		s.storeMu.Unlock()
		return nil
	}
	f := s.faults[i]
	s.faults = slices.Delete(s.faults, i, i+1)
	s.storeMu.Unlock()
	if f.step == nil {
		s.hits.Add(1)
		return f
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.exec(f.step); err != nil && s.hookErr == nil {
		s.hookErr = fmt.Errorf("at %s %s: %s: %w", op, target, strings.Join(f.step, " "), err)
	}
	return nil
}

// scriptBackend wraps memBackend with fault injection for a script.
type scriptBackend struct {
	*memBackend
	s *script
}

func bucketTarget(key string) string {
	switch {
	case strings.Contains(key, "/tile/entries/"):
		return "data-tile"
	case strings.Contains(key, "/tile/"):
		return "hash-tile"
	case strings.HasPrefix(key, "mirror/") && strings.HasSuffix(key, "/checkpoint"):
		return "mirror-checkpoint"
	case strings.HasSuffix(key, "/checkpoint"):
		return "checkpoint"
	}
	return "other"
}

func (b *scriptBackend) Upload(ctx context.Context, key string, data []byte, opts *ctlog.UploadOptions) error {
	f := b.s.hit("upload", bucketTarget(key), key)
	if f != nil && !f.after {
		return errInjected
	}
	if err := b.memBackend.Upload(ctx, key, data, opts); err != nil || f != nil {
		return cmpOr(err, errInjected)
	}
	return nil
}

func (b *scriptBackend) Fetch(ctx context.Context, key string) ([]byte, error) {
	if b.s.hit("fetch", bucketTarget(key), key) != nil {
		return nil, errInjected
	}
	return b.memBackend.Fetch(ctx, key)
}

// get returns the object at key, or nil.
func (b *scriptBackend) get(key string) []byte {
	data, _ := b.memBackend.Fetch(context.Background(), key)
	return data
}

// scriptLock wraps the shared memLockBackend for one Witness process, tracking
// which rows that process has seen so the harness can detect stale views in
// two-witness scripts.
type scriptLock struct {
	*memLockBackend
	s *script
	// seen records each row's bytes as this witness last read or wrote them
	// (nil for ErrLogNotFound). own counts this witness's Create/Replace calls.
	seen map[[sha256.Size]byte][]byte
	own  atomic.Int64
}

func (b *scriptLock) saw(key [sha256.Size]byte, data []byte, found bool) {
	b.s.storeMu.Lock()
	defer b.s.storeMu.Unlock()
	if b.seen[key] = nil; found {
		b.seen[key] = append([]byte{}, data...)
	}
}

func (b *scriptLock) wrote() {
	b.own.Add(1)
	b.s.rowWrites.Add(1)
}

// foreign returns the number of Create/Replace calls made by the other witness.
func (b *scriptLock) foreign() int64 {
	return b.s.rowWrites.Load() - b.own.Load()
}

// forget clears this witness's observed row history on restart.
func (b *scriptLock) forget() {
	b.s.storeMu.Lock()
	defer b.s.storeMu.Unlock()
	clear(b.seen)
}

// stale reports whether any row in seen now differs from what this witness last
// observed.
func (b *scriptLock) stale() bool {
	b.s.storeMu.Lock()
	defer b.s.storeMu.Unlock()
	for key, data := range b.seen {
		c, err := b.memLockBackend.Fetch(context.Background(), key)
		if (err == nil) != (data != nil) || err == nil && !bytes.Equal(c.Bytes(), data) {
			return true
		}
	}
	return false
}

// target classifies a LockBackend key for fault matching. Any unrecognized key
// belongs to signer (which only writes view head rows after startup).
func (b *scriptLock) target(key [sha256.Size]byte) string {
	config := &Config{ID: "https://example.com/witness"}
	if key == backendKeyForConfig(config) {
		return "config-row"
	}
	for _, l := range b.s.logs {
		if key == backendKeyForMirrorCheckpoint(config, l.origin) {
			return "mirror-row"
		}
		for _, vkey := range []string{l.vkey, l.otherKey} {
			if key == backendKeyForLogKey(config, sha256.Sum256([]byte(vkey))) {
				return "key-row"
			}
		}
	}
	return "head-row"
}

func (b *scriptLock) Fetch(ctx context.Context, key [sha256.Size]byte) (ctlog.LockedCheckpoint, error) {
	if b.s.hit("fetch", b.target(key), "") != nil {
		return nil, errInjected
	}
	c, err := b.memLockBackend.Fetch(ctx, key)
	if err == nil {
		b.saw(key, c.Bytes(), true)
	} else if errors.Is(err, ctlog.ErrLogNotFound) {
		b.saw(key, nil, false)
	}
	return c, err
}

func (b *scriptLock) Create(ctx context.Context, key [sha256.Size]byte, new []byte) error {
	f := b.s.hit("create", b.target(key), "")
	if f != nil && !f.after {
		return errInjected
	}
	if err := b.memLockBackend.Create(ctx, key, new); err != nil {
		return err
	}
	b.wrote()
	if f != nil {
		return errInjected
	}
	b.saw(key, new, true)
	return nil
}

func (b *scriptLock) Replace(ctx context.Context, old ctlog.LockedCheckpoint, new []byte) (ctlog.LockedCheckpoint, error) {
	key := old.(*memCheckpoint).logID
	f := b.s.hit("replace", b.target(key), "")
	if f != nil && !f.after {
		return nil, errInjected
	}
	c, err := b.memLockBackend.Replace(ctx, old, new)
	if err != nil {
		return nil, err
	}
	b.wrote()
	if f != nil {
		return nil, errInjected
	}
	b.saw(key, new, true)
	return c, nil
}

// get returns the row at key, or nil.
func (b *scriptLock) get(key [sha256.Size]byte) []byte {
	c, err := b.memLockBackend.Fetch(context.Background(), key)
	if err != nil {
		return nil
	}
	return c.Bytes()
}
