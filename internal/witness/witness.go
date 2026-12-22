package witness

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/signer"
	"filippo.io/sunlight/internal/xaes256gcm"
	"filippo.io/torchwood"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type Config struct {
	// ID identifies this witness in Lock, so multiple witnesses can share a
	// LockBackend without colliding. It must never change, and should match
	// the submission prefix (and View's ID).
	ID string

	// View is the signer view used to verify consistency and advance log heads.
	// All WitnessKeys and MirrorKey must belong to it.
	View signer.View

	// WitnessKeys sign checkpoints in add-checkpoint as soon as View accepts
	// them. If empty, this is a mirror-only witness: add-checkpoint still
	// updates View and returns an empty 200 OK body, and no witness checkpoint
	// is published.
	WitnessKeys []signer.Key

	// MirrorKey signs checkpoints in add-entries once the log's entries are
	// stored in Backend. If nil, c2sp.org/tlog-mirror endpoints are disabled.
	MirrorKey signer.Key

	// MirrorPath is the Backend prefix for mirror checkpoints, published at
	// <MirrorPath>/<origin hash>/checkpoint. It is required if MirrorKey is
	// set.
	//
	// Tiles are always stored under mirror/<origin hash>/tile/ because they
	// are key-independent and can be shared across rotated mirror keys.
	MirrorPath string

	Backend ctlog.Backend
	Lock    ctlog.LockBackend
	Log     *slog.Logger
}

// lockKey derives a LockBackend key for witness state, separate from ctlog,
// signer, and other witnesses sharing the same LockBackend.
func lockKey(config *Config, label, item string) [sha256.Size]byte {
	h := sha256.New()
	// Domain separation from [ctlog.logIDFromKey].
	h.Write(asn1.NullBytes)
	h.Write([]byte(label))
	binary.Write(h, binary.BigEndian, uint16(len(config.ID)))
	h.Write([]byte(config.ID))
	h.Write([]byte(item))
	return [sha256.Size]byte(h.Sum(nil))
}

func backendKeyForMirrorCheckpoint(config *Config, origin string) [sha256.Size]byte {
	return lockKey(config, "witness mirror checkpoint\n", origin)
}

func backendKeyForConfig(config *Config) [sha256.Size]byte {
	return lockKey(config, "witness logs\n", "")
}

func backendKeyForLogKey(config *Config, hash [sha256.Size]byte) [sha256.Size]byte {
	return lockKey(config, "witness log key\n", string(hash[:]))
}

// OriginHash returns the lowercase hex-encoded SHA-256 of the log origin, which
// identifies the log in the witness monitoring URL space per
// c2sp.org/tlog-witness:
//
//	GET <monitoring prefix>/<origin hash>/checkpoint
func OriginHash(origin string) string {
	h := sha256.Sum256([]byte(origin))
	return hex.EncodeToString(h[:])
}

type Witness struct {
	c          *Config
	ticketAEAD cipher.AEAD
	m          metrics

	// logs and meta are indexed by log origin. They must be accessed and
	// updated under logsMu. A copy of meta is stored in LockBackend as
	// [storedConfig]. Logs are updated additively by [Witness.AddLogs],
	// and entries of logs must never be removed or replaced.
	logsMu sync.RWMutex
	meta   map[string]logMeta
	logs   map[string]*logState

	// addMu serializes [Witness.AddLogs] calls.
	addMu sync.Mutex
}

func (w *Witness) stateForOrigin(origin string) (*logState, bool) {
	w.logsMu.RLock()
	defer w.logsMu.RUnlock()
	c, ok := w.logs[origin]
	return c, ok
}

func (w *Witness) metaForOrigin(origin string) (logMeta, bool) {
	w.logsMu.RLock()
	defer w.logsMu.RUnlock()
	m, ok := w.meta[origin]
	return m, ok
}

func (w *Witness) verifiersForOrigin(origin string) (note.Verifiers, bool) {
	l, ok := w.metaForOrigin(origin)
	if !ok {
		return nil, false
	}
	verifiers := make([]note.Verifier, 0, len(l.Verifiers))
	for _, v := range l.Verifiers {
		verifiers = append(verifiers, v)
	}
	return note.VerifierList(verifiers...), true
}

func (w *Witness) originIsMirrored(origin string) bool {
	l, ok := w.metaForOrigin(origin)
	if !ok {
		return false
	}
	return l.Mirror
}

func (w *Witness) nextEntryForOrigin(origin string) (int64, error) {
	l, ok := w.stateForOrigin(origin)
	if !ok {
		return 0, errUnknownLog
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.nextEntry == -1 {
		return 0, fmtErrorf("internal error: mirror not started")
	}
	return l.nextEntry, nil
}

func (w *Witness) Logs() (all, mirrored []string) {
	w.logsMu.RLock()
	defer w.logsMu.RUnlock()
	for origin, l := range w.meta {
		if l.Mirror {
			mirrored = append(mirrored, origin)
		}
		all = append(all, origin)
	}
	slices.Sort(all)
	slices.Sort(mirrored)
	return all, mirrored
}

// logMeta is stored in LockBackend as a [storedLog].
type logMeta struct {
	Verifiers []logVerifier

	// If Mirror is true, this log can use the c2sp.org/tlog-mirror endpoints.
	// [logState.pending] holds the latest checkpoint the log submitted, while
	// [logState.mirror] holds the latest fully mirrored checkpoint.
	//
	// As explained in c2sp.org/tlog-mirror, there is no strong locking between
	// the pending and mirror checkpoints, aside from the latter always being
	// behind the former.
	Mirror bool
}

// logState holds per-log locking and mirror state. The log's latest accepted
// tree itself is tracked by View, not here.
type logState struct {
	mu     sync.Mutex
	origin string

	// The fields below are only used for mirrored logs.

	// pending is the latest checkpoint submitted to this process, carrying the
	// log's signatures and View's receipt. It is kept only in memory.
	//
	// After a restart, the committed mirror checkpoint stands in for pending
	// until the log submits a new checkpoint (see [Witness.loadMirrorLocked]);
	// pending is nil only when the log has no mirror checkpoint either.
	pending *logCheckpoint

	// mirror is the committed mirror checkpoint and mirrorLock is its row in
	// LockBackend, loaded by [Witness.loadMirrorLocked] at startup or when the
	// log starts being mirrored. mirror.Receipt is populated if this process
	// committed it, or if it matched View.Head when loaded.
	mirror     *logCheckpoint
	mirrorLock ctlog.LockedCheckpoint

	// nextEntry is the next log entry index expected by add-entries. It is -1
	// until initialized by [Witness.loadMirrorLocked] (from an existing mirror
	// checkpoint) or [Witness.startMirror].
	nextEntry int64
}

func newLogState(origin string) *logState {
	return &logState{origin: origin, nextEntry: -1}
}

type logVerifier struct {
	vkey string
	note.Verifier
}

// storedConfig is stored as JSON in LockBackend at [backendKeyForConfig].
type storedConfig struct {
	// The keys "logs" and "log_meta" are reserved by older config formats.
	Logs map[string]storedLog `json:"origins"`
}

type storedLog struct {
	// Keys are the hex-encoded SHA-256 hashes of the vkeys of the log.
	//
	// Each vkey is stored once in LockBackend, at [backendKeyForLogKey]. The
	// logs of a CA share one ML-DSA-44 key, and the config of a witness with
	// hundreds of logs has to fit in a DynamoDB item.
	Keys []string

	Mirror bool
}

func newStoredConfig(meta map[string]logMeta) *storedConfig {
	stored := &storedConfig{Logs: make(map[string]storedLog, len(meta))}
	for origin, l := range meta {
		keys := make([]string, 0, len(l.Verifiers))
		for _, v := range l.Verifiers {
			hash := sha256.Sum256([]byte(v.vkey))
			keys = append(keys, hex.EncodeToString(hash[:]))
		}
		stored.Logs[origin] = storedLog{Keys: keys, Mirror: l.Mirror}
	}
	return stored
}

func fetchLogKey(ctx context.Context, config *Config, hash string) (logVerifier, error) {
	h, err := hex.DecodeString(hash)
	if err != nil || len(h) != sha256.Size {
		return logVerifier{}, fmt.Errorf("invalid key hash %q", hash)
	}
	stored, err := config.Lock.Fetch(ctx, backendKeyForLogKey(config, [sha256.Size]byte(h)))
	if err != nil {
		return logVerifier{}, err
	}
	if sha256.Sum256(stored.Bytes()) != [sha256.Size]byte(h) {
		return logVerifier{}, fmt.Errorf("stored key doesn't match hash %q", hash)
	}
	vkey := string(stored.Bytes())
	v, err := newLogVerifier(vkey)
	if err != nil {
		return logVerifier{}, err
	}
	return logVerifier{vkey: vkey, Verifier: v}, nil
}

// logCheckpoint is a checkpoint carrying only verified log signatures (no
// witness or mirror cosignatures). It represents either a pending checkpoint
// (in memory or inside a ticket) or a mirror checkpoint stored in LockBackend.
type logCheckpoint struct {
	torchwood.Checkpoint
	// Bytes is the re-encoded signed note (text plus LogSigs), ready to store
	// in LockBackend or embed in a ticket. It is nil for a synthesized
	// empty-tree checkpoint.
	Bytes   []byte
	LogSigs []note.Signature
	// Receipt is View's receipt for Tree, required by MirrorKey to sign it.
	// Nil on a mirror checkpoint loaded from LockBackend when View's head has
	// already moved past it.
	Receipt signer.Receipt
}

// pendingLocked returns the pending checkpoint, or errNoPendingCheckpoint if
// none has been submitted to this process and the log has no mirror checkpoint.
// Must be called with l.mu held.
func (l *logState) pendingLocked() (*logCheckpoint, error) {
	if l.pending == nil {
		return nil, errNoPendingCheckpoint
	}
	return l.pending, nil
}

// checkStartedLocked returns errNotStarted if this mirrored log has not yet
// been initialized by [Witness.startMirror] (no nextEntry, and View's head is
// still empty). Must be called with l.mu held.
//
// A log with a minimum index may have pruned older entries and therefore
// cannot prove consistency from an earlier tree. Holding back client
// add-checkpoint requests until startMirror runs ensures the first tree View
// accepts is the current checkpoint fetched directly from the log, rather than
// an older checkpoint submitted by a client that would permanently wedge View.
//
// Logs that already have a non-empty head are allowed through: startMirror
// either starts from that head or waits for the log to submit a newer one.
func (w *Witness) checkStartedLocked(ctx context.Context, l *logState) error {
	if l.nextEntry != -1 {
		return nil
	}
	head, err := w.c.View.Head(ctx, l.origin)
	if err != nil {
		return fmtErrorf("internal error: couldn't get the head of the view")
	}
	if head.N != 0 {
		return nil
	}
	return errNotStarted
}

// loadMirrorLocked fetches a mirrored log's committed mirror checkpoint from
// LockBackend and updates l.mirror, l.mirrorLock, and l.nextEntry. Must be
// called with l.mu held.
//
// If a mirror checkpoint exists, nextEntry advances to at least its size. On
// restart this discards uncommitted upload progress, avoiding extra persisted
// state. If LockBackend still holds the same bytes as l.mirror, l.mirror keeps
// its in-memory receipt.
//
// When l.pending is nil (e.g. at startup), the mirror checkpoint stands in as
// the pending checkpoint until the log submits a new one. If it still matches
// View.Head, loadMirrorLocked obtains a fresh receipt from View so MirrorKey
// can re-sign it; otherwise its Receipt stays nil until the log submits again.
func (w *Witness) loadMirrorLocked(ctx context.Context, l *logState) error {
	lock, err := w.c.Lock.Fetch(ctx, backendKeyForMirrorCheckpoint(w.c, l.origin))
	if err != nil {
		return fmt.Errorf("couldn't fetch mirror checkpoint: %w", err)
	}
	if l.mirror == nil || !bytes.Equal(lock.Bytes(), l.mirror.Bytes) {
		c, err := w.openCheckpoint(l.origin, lock)
		if err != nil {
			return err
		}
		l.mirror = c
	}
	l.mirrorLock = lock
	w.m.MirrorSize.WithLabelValues(l.origin).Set(float64(l.mirror.N))
	if len(l.mirror.Bytes) != 0 && l.nextEntry < l.mirror.N {
		l.nextEntry = l.mirror.N
		w.m.MirrorNextEntry.WithLabelValues(l.origin).Set(float64(l.mirror.N))
		// If another process advanced the mirror checkpoint past our cached
		// pending checkpoint, drop pending so clients can't upload against it.
		if l.pending != nil && l.pending.N < l.nextEntry {
			l.pending = nil
		}
	}
	if len(l.mirror.Bytes) != 0 && l.pending == nil {
		l.pending = l.mirror
		if len(l.mirror.Receipt) != 0 {
			return nil
		}
		head, err := w.c.View.Head(ctx, l.origin)
		if err != nil {
			return fmt.Errorf("couldn't get the head of the view: %w", err)
		}
		if head != l.mirror.Tree {
			return nil
		}
		receipt, err := w.c.View.Update(ctx, l.origin, head.N, head, nil)
		if err != nil {
			return fmt.Errorf("couldn't get a receipt for the head of the view: %w", err)
		}
		c := *l.mirror
		c.Receipt = receipt
		l.mirror, l.pending = &c, &c
	}
	return nil
}

// openCheckpoint parses a mirror checkpoint from LockBackend and verifies the
// log's signature. An empty value returns the zero-size empty tree.
//
// Note that verification here is not a security control: a malicious lock
// backend could simply empty out the checkpoint, or roll it back.
func (w *Witness) openCheckpoint(origin string, lock ctlog.LockedCheckpoint) (*logCheckpoint, error) {
	if len(lock.Bytes()) == 0 {
		return &logCheckpoint{
			Checkpoint: torchwood.Checkpoint{
				Origin: origin,
				Tree:   tlog.Tree{N: 0, Hash: emptyTreeHash},
			},
		}, nil
	}
	return w.parseCheckpoint(origin, lock.Bytes())
}

// parseCheckpoint opens a log-signed checkpoint note and checks that its origin
// matches origin.
func (w *Witness) parseCheckpoint(origin string, checkpoint []byte) (*logCheckpoint, error) {
	v, ok := w.verifiersForOrigin(origin)
	if !ok {
		return nil, fmtErrorf("internal error: no keys for known log")
	}
	n, err := note.Open(checkpoint, v)
	if err != nil {
		return nil, fmtErrorf("internal error: can't open stored checkpoint")
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return nil, fmtErrorf("internal error: can't parse stored checkpoint")
	}
	if c.Origin != origin {
		return nil, fmtErrorf("internal error: incoherent stored checkpoint")
	}
	return &logCheckpoint{
		Checkpoint: c,
		Bytes:      checkpoint,
		LogSigs:    n.Sigs,
	}, nil
}

func marshalNote(text string, sigs ...note.Signature) []byte {
	return slices.Concat([]byte(text), []byte("\n"), signatureLines(sigs...))
}

func signatureLines(sigs ...note.Signature) []byte {
	var b bytes.Buffer
	for _, sig := range sigs {
		fmt.Fprintf(&b, "— %s %s\n", sig.Name, sig.Base64)
	}
	return b.Bytes()
}

func NewWitness(ctx context.Context, config *Config) (*Witness, error) {
	if config.ID == "" || len(config.ID) > math.MaxUint16 {
		return nil, fmt.Errorf("invalid witness ID %q", config.ID)
	}
	if config.MirrorKey != nil {
		name := config.MirrorKey.Verifier().Name()
		for _, k := range config.WitnessKeys {
			if k.Verifier().Name() == name {
				return nil, fmt.Errorf("mirror name must be different from witness name")
			}
		}
		if len(name) > 255 {
			return nil, fmt.Errorf("mirror name too long: %d bytes (max 255)", len(name))
		}
		if config.MirrorPath == "" {
			return nil, fmt.Errorf("mirror path is required with a mirror key")
		}
	}

	w := &Witness{c: config, m: initMetrics()}

	ticketKey := make([]byte, xaes256gcm.KeySize)
	rand.Read(ticketKey)
	var err error
	w.ticketAEAD, err = xaes256gcm.New(ticketKey)
	if err != nil {
		return nil, fmt.Errorf("couldn't create ticket AEAD: %w", err)
	}

	configJSON, err := config.Lock.Fetch(ctx, backendKeyForConfig(config))
	if errors.Is(err, ctlog.ErrLogNotFound) {
		config.Log.WarnContext(ctx, "witness config not found in backend; creating new empty config")
		if err := config.Lock.Create(ctx, backendKeyForConfig(config), []byte("{}")); err != nil {
			return nil, fmt.Errorf("couldn't create witness config in backend: %w", err)
		}
		configJSON, err = config.Lock.Fetch(ctx, backendKeyForConfig(config))
	}
	if err != nil {
		return nil, fmt.Errorf("couldn't fetch witness config from backend: %w", err)
	}
	var stored storedConfig
	if err := json.Unmarshal(configJSON.Bytes(), &stored); err != nil {
		return nil, fmt.Errorf("couldn't parse stored witness config: %w", err)
	}

	w.meta = make(map[string]logMeta, len(stored.Logs))
	w.logs = make(map[string]*logState, len(stored.Logs))
	verifiers := make(map[string]logVerifier)
	for origin, l := range stored.Logs {
		meta := logMeta{Mirror: l.Mirror}
		for _, hash := range l.Keys {
			v, ok := verifiers[hash]
			if !ok {
				v, err = fetchLogKey(ctx, config, hash)
				if err != nil {
					return nil, fmt.Errorf("couldn't fetch key of log %q: %w", origin, err)
				}
				verifiers[hash] = v
			}
			meta.Verifiers = append(meta.Verifiers, v)
		}
		w.meta[origin] = meta
		w.logs[origin] = newLogState(origin)
	}
	if config.MirrorKey != nil {
		for origin, meta := range w.meta {
			if !meta.Mirror {
				continue
			}
			l := w.logs[origin]
			l.mu.Lock()
			err := w.loadMirrorLocked(ctx, l)
			l.mu.Unlock()
			if err != nil {
				return nil, fmt.Errorf("couldn't load mirror checkpoint of log %q: %w", origin, err)
			}
		}
	}

	w.m.KnownLogs.Set(float64(len(stored.Logs)))
	w.m.MirroredLogs.Set(float64(countMirrored(w.meta)))
	config.Log.InfoContext(ctx, "starting witness", "id", config.ID, "logs", len(stored.Logs))
	return w, nil
}

func (w *Witness) cosignerNames() []string {
	var names []string
	for _, k := range w.c.WitnessKeys {
		names = append(names, k.Verifier().Name())
	}
	if w.c.MirrorKey != nil {
		names = append(names, w.c.MirrorKey.Verifier().Name())
	}
	return names
}

func countMirrored(meta map[string]logMeta) int {
	var mirrored int
	for _, l := range meta {
		if l.Mirror {
			mirrored++
		}
	}
	return mirrored
}

// A Log is an input to [Witness.AddLogs].
type Log struct {
	// Origin is the origin of the log.
	Origin string

	// VKey is the verifier key of the log, a regular Ed25519 key or an
	// ML-DSA-44 cosignature key.
	VKey string

	// Mirror is whether the log can use the c2sp.org/tlog-mirror endpoints.
	Mirror bool

	// MinIndex is the index of the first entry to mirror, if the witness
	// didn't mirror any entry of the log yet.
	//
	// The mirror starts at the previous multiple of 256. If MinIndex is
	// math.MaxInt64, the mirror starts at the current size of the log.
	MinIndex int64

	// Prefix is the c2sp.org/tlog-tiles URL prefix of the log. It is only
	// used to start mirroring at MinIndex, if MinIndex is not zero.
	Prefix string
}

// PullLogList reads the c2sp.org/tlog-list log list at url, an HTTPS URL or a
// file path, and adds its logs with [Witness.AddLogs]. If mirror is true, the
// logs can use the c2sp.org/tlog-mirror endpoints.
func (w *Witness) PullLogList(ctx context.Context, url string, mirror bool) (err error) {
	defer func() {
		if err != nil {
			w.m.ListPullErrors.WithLabelValues(url).Inc()
		} else {
			w.m.ListPullTime.WithLabelValues(url).SetToCurrentTime()
		}
	}()

	if mirror && w.c.MirrorKey == nil {
		return fmt.Errorf("mirror log list provided but mirror is not configured")
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var body []byte
	switch {
	case strings.HasPrefix(url, "https://"):
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return fmt.Errorf("failed to create log list request: %w", err)
		}
		req.Header.Set("User-Agent", "+https://filippo.io/sunlight")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("failed to fetch log list: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("failed to fetch log list: %s", resp.Status)
		}
		body, err = io.ReadAll(resp.Body)
		if err != nil {
			return fmt.Errorf("failed to read log list response: %w", err)
		}
	case strings.Contains(url, "://"):
		return fmt.Errorf("unsupported log list scheme (must be HTTPS): %q", url)
	default:
		var err error
		body, err = os.ReadFile(url)
		if err != nil {
			return fmt.Errorf("failed to read log list file: %w", err)
		}
	}
	logs, err := parseLogList(body)
	if err != nil {
		return fmt.Errorf("failed to parse log list: %w", err)
	}
	for i := range logs {
		logs[i].Mirror = mirror
	}
	return w.AddLogs(ctx, url, logs)
}

// AddLogs adds logs to the witness. Logs are never removed, and the key of a
// known log never changes.
//
// If a log can't be added, AddLogs logs the reason, skips the log, and carries
// on with the others. In particular, AddLogs skips a log if the witness
// already knows its origin with a different key.
//
// AddLogs also gets the mirrored logs ready for add-entries requests, see
// [Witness.startMirror]. If that fails, AddLogs does not return an error, but
// logs the reason, and the next call to AddLogs tries again.
//
// list is the source of the logs, for log lines and metrics.
func (w *Witness) AddLogs(ctx context.Context, list string, logs []Log) error {
	w.addMu.Lock()
	defer w.addMu.Unlock()

	w.logsMu.RLock()
	newMeta := maps.Clone(w.meta)
	w.logsMu.RUnlock()

	var skipped int
	var mirrored []Log
	for _, log := range logs {
		if err := w.addLog(ctx, newMeta, list, log); err != nil {
			w.c.Log.ErrorContext(ctx, "skipping log", "origin", log.Origin, "list", list, "err", err)
			skipped++
		} else if log.Mirror {
			mirrored = append(mirrored, log)
		}
	}

	// We don't actually need the compare-and-swap semantics to update the
	// config, a config rollback would not cause a checkpoint rollback.
	oldConfig, err := w.c.Lock.Fetch(ctx, backendKeyForConfig(w.c))
	if err != nil {
		return fmt.Errorf("couldn't fetch existing witness config from backend: %w", err)
	}
	newConfig, err := json.Marshal(newStoredConfig(newMeta))
	if err != nil {
		return fmt.Errorf("couldn't marshal updated witness config: %w", err)
	}
	if _, err := w.c.Lock.Replace(ctx, oldConfig, newConfig); err != nil {
		return fmt.Errorf("couldn't store updated witness config: %w", err)
	}

	w.logsMu.Lock()
	for origin := range newMeta {
		if _, ok := w.logs[origin]; !ok {
			w.logs[origin] = newLogState(origin)
		}
	}
	w.meta = newMeta
	w.logsMu.Unlock()
	w.m.KnownLogs.Set(float64(len(newMeta)))
	w.m.MirroredLogs.Set(float64(countMirrored(newMeta)))
	w.m.ListSkippedLogs.WithLabelValues(list).Set(float64(skipped))

	for _, log := range mirrored {
		if err := w.startMirror(ctx, log); err != nil {
			w.c.Log.ErrorContext(ctx, "failed to start mirroring log", "origin", log.Origin, "list", list, "err", err)
			w.m.MirrorStartErrors.WithLabelValues(log.Origin).Inc()
		}
	}
	return nil
}

func (w *Witness) addLog(ctx context.Context, meta map[string]logMeta, list string, log Log) error {
	if slices.Contains(w.cosignerNames(), log.Origin) {
		return errors.New("origin collides with the witness or mirror cosigner name")
	}
	if log.Mirror && w.c.MirrorKey == nil {
		return errors.New("mirror is not configured")
	}

	l, ok := meta[log.Origin]
	if ok {
		if !slices.ContainsFunc(l.Verifiers, func(v logVerifier) bool {
			return v.vkey == log.VKey
		}) {
			return fmt.Errorf("listed with vkey %q, but already configured with a different key", log.VKey)
		}
	} else {
		v, err := newLogVerifier(log.VKey)
		if err != nil {
			return fmt.Errorf("couldn't parse vkey %q: %w", log.VKey, err)
		}
		w.c.Log.InfoContext(ctx, "adding new log to witness config", "origin", log.Origin, "vkey", log.VKey,
			"mirror", log.Mirror, "list", list)

		// Create() fails if another log has the same key.
		hash := sha256.Sum256([]byte(log.VKey))
		createErr := w.c.Lock.Create(ctx, backendKeyForLogKey(w.c, hash), []byte(log.VKey))
		if _, err := fetchLogKey(ctx, w.c, hex.EncodeToString(hash[:])); err != nil {
			return fmt.Errorf("couldn't fetch stored key: %w (Create() error: %q)", err, createErr)
		}

		l = logMeta{Verifiers: []logVerifier{{vkey: log.VKey, Verifier: v}}}
	}

	if log.Mirror && !l.Mirror {
		// Create() might fail if the log was previously removed or if an
		// earlier AddLogs crashed before saving the updated config.
		createErr := w.c.Lock.Create(ctx, backendKeyForMirrorCheckpoint(w.c, log.Origin), nil)
		if _, err := w.c.Lock.Fetch(ctx, backendKeyForMirrorCheckpoint(w.c, log.Origin)); err != nil {
			return fmt.Errorf("couldn't fetch empty mirror checkpoint: %w (Create() error: %q)", err, createErr)
		}
		l.Mirror = true
	}
	meta[log.Origin] = l
	return nil
}

func (w *Witness) Handler() http.Handler {
	addCheckpointLabels := prometheus.Labels{"endpoint": "add-checkpoint"}
	addCheckpoint := http.Handler(http.HandlerFunc(w.serveAddCheckpoint))
	addCheckpoint = promhttp.InstrumentHandlerCounter(w.m.ReqCount.MustCurryWith(addCheckpointLabels), addCheckpoint)
	addCheckpoint = promhttp.InstrumentHandlerDuration(w.m.ReqDuration.MustCurryWith(addCheckpointLabels), addCheckpoint)
	addCheckpoint = promhttp.InstrumentHandlerInFlight(w.m.ReqInFlight.With(addCheckpointLabels), addCheckpoint)
	addCheckpoint = http.MaxBytesHandler(addCheckpoint, 128*1024)

	signSubtreeLabels := prometheus.Labels{"endpoint": "sign-subtree"}
	signSubtree := http.Handler(http.HandlerFunc(w.serveSignSubtree))
	signSubtree = promhttp.InstrumentHandlerCounter(w.m.ReqCount.MustCurryWith(signSubtreeLabels), signSubtree)
	signSubtree = promhttp.InstrumentHandlerDuration(w.m.ReqDuration.MustCurryWith(signSubtreeLabels), signSubtree)
	signSubtree = promhttp.InstrumentHandlerInFlight(w.m.ReqInFlight.With(signSubtreeLabels), signSubtree)
	signSubtree = http.MaxBytesHandler(signSubtree, 128*1024)

	addEntriesLabels := prometheus.Labels{"endpoint": "add-entries"}
	addEntries := http.Handler(http.HandlerFunc(w.serveAddEntries))
	addEntries = promhttp.InstrumentHandlerCounter(w.m.ReqCount.MustCurryWith(addEntriesLabels), addEntries)
	addEntries = promhttp.InstrumentHandlerDuration(w.m.ReqDuration.MustCurryWith(addEntriesLabels), addEntries)
	addEntries = promhttp.InstrumentHandlerRequestSize(w.m.ReqSize.MustCurryWith(addEntriesLabels), addEntries)
	addEntries = promhttp.InstrumentHandlerInFlight(w.m.ReqInFlight.With(addEntriesLabels), addEntries)
	// One worst-case entry package is 256 * 64 KiB plus the proof.
	addEntries = http.MaxBytesHandler(addEntries, 20*1024*1024)

	mux := http.NewServeMux()
	mux.Handle("POST /add-checkpoint", addCheckpoint)
	mux.Handle("OPTIONS /add-checkpoint", addCheckpoint)
	mux.Handle("POST /sign-subtree", signSubtree)
	mux.Handle("OPTIONS /sign-subtree", signSubtree)
	mux.Handle("POST /add-entries", addEntries)
	return mux
}

type conflictError struct {
	known int64
}

func (*conflictError) Error() string { return "known tree size doesn't match provided old size" }

type mirrorConflictError struct {
	pending int64
	next    int64
	ticket  []byte
}

func (*mirrorConflictError) Error() string {
	return "mirror log state doesn't match provided start/end"
}

var errUnknownLog = fmtErrorf("unknown log")
var errInvalidSignature = fmtErrorf("invalid signature")
var errBadRequest = fmtErrorf("invalid input")
var errBadCheckpoint = fmtErrorf("invalid checkpoint")
var errExtensions = fmtErrorf("invalid checkpoint: extension lines are not supported")
var errProof = fmtErrorf("bad consistency proof")
var errNotMirrored = fmtErrorf("log is not mirrored")
var errNoPendingCheckpoint = fmtErrorf("no pending checkpoint for log")

// errNoReceipt is returned when the loaded mirror checkpoint is standing in for
// the pending checkpoint, but View has already moved past it (because the
// witness restarted after a newer add-checkpoint), so MirrorKey cannot sign
// until the log submits a checkpoint again.
var errNoReceipt = fmtErrorf("no pending checkpoint for log since the mirror restarted")
var errNotStarted = fmtErrorf("mirror is not ready for log")
var errInvalidProof = fmtErrorf("invalid proof")
var errMissingBody = fmtErrorf("missing or truncated request body")

// emptyTreeHash is the root hash of a tree of size zero: the hash of the empty
// string, per RFC 6962, Section 2.1.
var emptyTreeHash, _ = tlog.TreeHash(0, nil)

var optsHashTile = &ctlog.UploadOptions{Immutable: true}
var optsDataTile = &ctlog.UploadOptions{Compressed: true, Immutable: true}
var optsCheckpoint = &ctlog.UploadOptions{ContentType: "text/plain; charset=utf-8"}

func (w *Witness) serveAddCheckpoint(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		rw.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		rw.WriteHeader(http.StatusNoContent)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.c.Log.DebugContext(r.Context(), "error reading request body", "error", err)
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	cosig, err := w.processAddCheckpointRequest(r.Context(), body, false)
	if err, ok := err.(*conflictError); ok {
		rw.Header().Set("Content-Type", "text/x.tlog.size")
		rw.WriteHeader(http.StatusConflict)
		fmt.Fprintf(rw, "%d\n", err.known)
		return
	}
	switch err {
	case errUnknownLog:
		http.Error(rw, err.Error(), http.StatusNotFound)
		return
	case errInvalidSignature:
		http.Error(rw, err.Error(), http.StatusForbidden)
		return
	case errBadRequest, errBadCheckpoint, errExtensions:
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	case errProof:
		http.Error(rw, err.Error(), http.StatusUnprocessableEntity)
		return
	case errNotStarted:
		http.Error(rw, err.Error(), http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := rw.Write(cosig); err != nil {
		w.c.Log.DebugContext(r.Context(), "error writing response", "error", err)
	}
}

// processAddCheckpointRequest handles an add-checkpoint request body.
// starting is true for the internal submission made by [Witness.startMirror].
func (w *Witness) processAddCheckpointRequest(ctx context.Context, body []byte, starting bool) (cosig []byte, err error) {
	labels := prometheus.Labels{"error": "", "origin": "", "progress": ""}
	defer func() {
		if err != nil {
			labels["error"] = errorLabel(err)
		}
		w.m.AddCheckpointCount.With(labels).Inc()
	}()
	body, noteBytes, ok := bytes.Cut(body, []byte("\n\n"))
	if !ok {
		return nil, errBadRequest
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) < 1 {
		return nil, errBadRequest
	}
	size, ok := strings.CutPrefix(lines[0], "old ")
	if !ok {
		return nil, errBadRequest
	}
	oldSize, err := strconv.ParseInt(size, 10, 64)
	if err != nil || oldSize < 0 || size != strconv.FormatInt(oldSize, 10) {
		return nil, errBadRequest
	}
	proof := make(tlog.TreeProof, len(lines[1:]))
	for i, h := range lines[1:] {
		proof[i], err = tlog.ParseHash(h)
		if err != nil {
			return nil, errBadRequest
		}
	}
	origin, _, _ := strings.Cut(string(noteBytes), "\n")
	v, ok := w.verifiersForOrigin(origin)
	if !ok {
		return nil, errUnknownLog
	}
	labels["origin"] = origin
	n, err := note.Open(noteBytes, v)
	switch err.(type) {
	case *note.UnverifiedNoteError, *note.InvalidSignatureError:
		return nil, errInvalidSignature
	}
	if err != nil {
		return nil, errBadRequest
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return nil, errBadCheckpoint
	}
	if origin != c.Origin {
		return nil, fmtErrorf("internal error: incoherent parsing")
	}
	if c.Extension != "" {
		return nil, errExtensions
	}
	labels["progress"] = "false"
	if c.N > oldSize {
		labels["progress"] = "true"
	}
	return w.updateCheckpoint(ctx, c.Origin, oldSize, c.N, c.Hash, proof, n, starting)
}

func (w *Witness) updateCheckpoint(ctx context.Context, origin string,
	oldSize, newSize int64, newHash tlog.Hash, proof tlog.TreeProof,
	submitted *note.Note, starting bool) ([]byte, error) {

	l, ok := w.stateForOrigin(origin)
	if !ok {
		return nil, fmtErrorf("internal error: lock not found for known log")
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if oldSize > newSize {
		return nil, errBadRequest
	}
	if newSize == 0 && newHash != emptyTreeHash {
		return nil, errProof
	}
	if !starting && w.originIsMirrored(origin) && w.c.MirrorKey != nil {
		if err := w.checkStartedLocked(ctx, l); err != nil {
			return nil, err
		}
	}

	tree := tlog.Tree{N: newSize, Hash: newHash}
	receipt, err := w.c.View.Update(ctx, origin, oldSize, tree, proof)
	if err, ok := errors.AsType[*signer.ConflictError](err); ok {
		return nil, &conflictError{err.Head.N}
	}
	if errors.Is(err, signer.ErrInconsistent) {
		return nil, errProof
	}
	if err != nil {
		return nil, fmtErrorf("internal error: failed to update the view")
	}

	// Re-encode the parsed checkpoint rather than storing or publishing the
	// submitted bytes verbatim, to avoid parser differentials, and keep only
	// the verified log signatures so unverified ones can't collide with ours.
	// https://bsky.app/profile/filippo.abyssdomain.expert/post/3lezjsf6wc2os
	text := torchwood.Checkpoint{Origin: origin, Tree: tree}.String()

	if w.originIsMirrored(origin) {
		l.pending = &logCheckpoint{
			Checkpoint: torchwood.Checkpoint{Origin: origin, Tree: tree},
			Bytes:      marshalNote(text, submitted.Sigs...),
			LogSigs:    submitted.Sigs,
			Receipt:    receipt,
		}
	}

	w.m.LogSize.WithLabelValues(origin).Set(float64(newSize))

	if len(w.c.WitnessKeys) == 0 {
		// Per c2sp.org/tlog-mirror, a mirror-only server returns an empty body.
		return nil, nil
	}

	var cosigs []note.Signature
	for _, k := range w.c.WitnessKeys {
		sig, err := k.SignCheckpoint(ctx, origin, tree, receipt)
		if err != nil {
			return nil, fmtErrorf("internal error: failed to sign note")
		}
		cosigs = append(cosigs, sig)
	}

	signed := marshalNote(text, slices.Concat(submitted.Sigs, cosigs)...)
	backendKey := OriginHash(origin) + "/checkpoint"
	if err := w.c.Backend.Upload(ctx, backendKey, signed, optsCheckpoint); err != nil {
		// Uploading the checkpoint to the public bucket failed, but View
		// already accepted the tree, so witnessing can continue.
		//
		// Don't return the cosignatures before they are published, as monitors
		// wouldn't see them. The client can resubmit the same checkpoint
		// (with oldSize == newSize) to retry.
		return nil, fmtErrorf("internal error: failed to upload new checkpoint to backend: %w", err)
	}

	return signatureLines(cosigs...), nil
}

func (w *Witness) serveSignSubtree(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		rw.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		rw.WriteHeader(http.StatusNoContent)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.c.Log.DebugContext(r.Context(), "error reading request body", "error", err)
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	cosig, err := w.processSignSubtreeRequest(r.Context(), body)
	switch err {
	case errUnknownLog:
		http.Error(rw, err.Error(), http.StatusNotFound)
		return
	case errInvalidSignature:
		http.Error(rw, err.Error(), http.StatusForbidden)
		return
	case errBadRequest, errBadCheckpoint, errExtensions:
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	case errProof:
		http.Error(rw, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := rw.Write(cosig); err != nil {
		w.c.Log.DebugContext(r.Context(), "error writing response", "error", err)
	}
}

func (w *Witness) processSignSubtreeRequest(ctx context.Context, body []byte) (cosig []byte, err error) {
	labels := prometheus.Labels{"error": "", "origin": ""}
	defer func() {
		if err != nil {
			labels["error"] = errorLabel(err)
		}
		w.m.SignSubtreeCount.With(labels).Inc()
	}()
	body, noteBytes, ok := bytes.Cut(body, []byte("\n\n"))
	if !ok {
		return nil, errBadRequest
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) < 2 {
		return nil, errBadRequest
	}
	startEnd, ok := strings.CutPrefix(lines[0], "subtree ")
	if !ok {
		return nil, errBadRequest
	}
	startString, endString, ok := strings.Cut(startEnd, " ")
	if !ok {
		return nil, errBadRequest
	}
	start, err := strconv.ParseInt(startString, 10, 64)
	if err != nil || start < 0 || startString != strconv.FormatInt(start, 10) {
		return nil, errBadRequest
	}
	end, err := strconv.ParseInt(endString, 10, 64)
	if err != nil || end < 0 || endString != strconv.FormatInt(end, 10) {
		return nil, errBadRequest
	}
	if !torchwood.ValidSubtree(start, end) {
		return nil, errBadRequest
	}
	subtreeHash, err := tlog.ParseHash(lines[1])
	if err != nil {
		return nil, errBadRequest
	}
	proof := make(torchwood.SubtreeProof, len(lines[2:]))
	for i, h := range lines[2:] {
		proof[i], err = tlog.ParseHash(h)
		if err != nil {
			return nil, errBadRequest
		}
	}
	origin, _, _ := strings.Cut(string(noteBytes), "\n")

	if _, ok := w.metaForOrigin(origin); !ok {
		return nil, errUnknownLog
	}
	labels["origin"] = origin

	// Only ML-DSA-44 keys support subtree signing.
	var keys []signer.Key
	var verifiers []note.Verifier
	for _, k := range append(slices.Clone(w.c.WitnessKeys), w.c.MirrorKey) {
		if k == nil {
			continue
		}
		if _, ok := k.Verifier().PublicKey().(*mldsa.PublicKey); ok {
			keys = append(keys, k)
			verifiers = append(verifiers, k.Verifier())
		}
	}
	n, err := note.Open(noteBytes, note.VerifierList(verifiers...))
	switch err.(type) {
	case *note.UnverifiedNoteError, *note.InvalidSignatureError:
		return nil, errInvalidSignature
	}
	if err != nil {
		return nil, errBadRequest
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return nil, errBadCheckpoint
	}
	if origin != c.Origin {
		return nil, fmtErrorf("internal error: incoherent parsing")
	}
	if c.Extension != "" {
		return nil, errExtensions
	}
	if c.N < end {
		return nil, errBadRequest
	}
	if len(n.Sigs)+len(n.UnverifiedSigs) != 1 {
		return nil, errBadRequest
	}

	if torchwood.CheckSubtree(proof, c.N, c.Hash, start, end, subtreeHash) != nil {
		return nil, errProof
	}

	i := slices.IndexFunc(keys, func(k signer.Key) bool {
		return k.Verifier().Name() == n.Sigs[0].Name && k.Verifier().KeyHash() == n.Sigs[0].Hash
	})
	if i < 0 {
		return nil, fmtErrorf("internal error: signature from unexpected key %q", n.Sigs[0].Name)
	}
	sig, err := keys[i].SignSubtree(ctx, c.Origin, c.Tree, n.Sigs[0], start, end, subtreeHash, proof)
	if err != nil {
		return nil, fmtErrorf("internal error: failed to sign subtree for signer %q", n.Sigs[0].Name)
	}
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n"), nil
}

// testingOnlyBeforeAddEntriesCommit, if not nil, is called by serveAddEntries
// after all entry packages are processed and before the final commit, with no
// locks held. It lets tests interleave a concurrent request between the two
// phases.
var testingOnlyBeforeAddEntriesCommit func()

// testingOnlyBeforeAddEntriesPackage, if not nil, is called by
// processAddEntriesPackages before each entry package is read and processed,
// with the index of the first entry of the package, and with no locks held. It
// lets tests interleave a concurrent request between two packages.
var testingOnlyBeforeAddEntriesPackage func(start int64)

const addEntriesTimeout = 5 * time.Minute

func (w *Witness) serveAddEntries(rw http.ResponseWriter, r *http.Request) {
	labels := prometheus.Labels{"error": "", "origin": ""}
	defer func() {
		w.m.AddEntriesCount.With(labels).Inc()
	}()
	httpError := func(error string, code int) {
		labels["error"] = error
		http.Error(rw, error, code)
	}

	if r.Header.Get("Content-Type") != "application/octet-stream" {
		httpError("invalid content type", http.StatusUnsupportedMediaType)
		return
	}

	// Override the server-wide read and write timeouts for the long add-entries
	// upload. Leave margin to write the "202 Accepted" response on a read timeout.
	rc := http.NewResponseController(rw)
	if err := rc.SetReadDeadline(time.Now().Add(addEntriesTimeout)); err != nil {
		w.c.Log.DebugContext(r.Context(), "failed to set read deadline", "error", err)
	}
	if err := rc.SetWriteDeadline(time.Now().Add(addEntriesTimeout + 15*time.Second)); err != nil {
		w.c.Log.DebugContext(r.Context(), "failed to set write deadline", "error", err)
	}
	ctx, cancel := context.WithTimeout(r.Context(), addEntriesTimeout)
	defer cancel()

	rw.Header().Set("Accept-Encoding", "gzip")
	body := r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			httpError("failed to create gzip reader", http.StatusBadRequest)
			return
		}
		defer gz.Close()
		body = gz
	}

	origin, err := readUint8LengthPrefixed(body)
	if err != nil || len(origin) == 0 {
		httpError("failed to read origin", http.StatusBadRequest)
		return
	}
	uploadStart, err := readUint64(body)
	if err != nil {
		httpError("failed to read upload start", http.StatusBadRequest)
		return
	}
	uploadEnd, err := readUint64(body)
	if err != nil {
		httpError("failed to read upload end", http.StatusBadRequest)
		return
	}
	if uploadEnd < uploadStart {
		httpError("upload end must be >= upload start", http.StatusBadRequest)
		return
	}
	ticket, err := readUint16LengthPrefixed(body)
	if err != nil {
		httpError("failed to read ticket", http.StatusBadRequest)
		return
	}

	pending, err := w.processAddEntriesMetadata(ctx, string(origin), uploadStart, uploadEnd, ticket)
	if err != errUnknownLog {
		// Known origins are a bounded label set, unknown ones are not.
		labels["origin"] = string(origin)
	}
	if err != nil {
		labels["error"] = errorLabel(err)
	}
	switch err {
	case errUnknownLog:
		http.Error(rw, err.Error(), http.StatusNotFound)
		return
	case errNoPendingCheckpoint, errNoReceipt:
		// The log must submit a checkpoint via add-checkpoint first.
		http.Error(rw, err.Error(), http.StatusUnprocessableEntity)
		return
	case errNotMirrored:
		http.Error(rw, err.Error(), http.StatusForbidden)
		return
	case errNotStarted:
		http.Error(rw, err.Error(), http.StatusServiceUnavailable)
		return
	}
	var mirrorConflict *mirrorConflictError
	if errors.As(err, &mirrorConflict) {
		httpErrorMirrorInfo(rw, mirrorConflict, http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	err = w.processAddEntriesPackages(ctx, body, uploadStart, uploadEnd, pending)
	if err != nil {
		labels["error"] = errorLabel(err)
	}
	switch err {
	case errMissingBody, errBadRequest:
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	case errInvalidProof:
		http.Error(rw, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if errors.As(err, &mirrorConflict) {
		httpErrorMirrorInfo(rw, mirrorConflict, http.StatusAccepted)
		return
	}
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	if testingOnlyBeforeAddEntriesCommit != nil {
		testingOnlyBeforeAddEntriesCommit()
	}

	sigs, err := w.processAddEntriesCommit(ctx, pending)
	if err != nil {
		labels["error"] = errorLabel(err)
	}
	if errors.As(err, &mirrorConflict) {
		httpErrorMirrorInfo(rw, mirrorConflict, http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	if _, err := rw.Write(sigs); err != nil {
		w.c.Log.DebugContext(ctx, "error writing response", "error", err)
	}
}

func httpErrorMirrorInfo(rw http.ResponseWriter, mirrorConflict *mirrorConflictError, code int) {
	rw.Header().Set("Content-Type", "text/x.tlog.mirror-info")
	rw.WriteHeader(code)
	fmt.Fprintf(rw, "%d\n", mirrorConflict.pending)
	fmt.Fprintf(rw, "%d\n", mirrorConflict.next)
	fmt.Fprintf(rw, "%s\n", base64.StdEncoding.EncodeToString(mirrorConflict.ticket))
}

func (w *Witness) processAddEntriesMetadata(ctx context.Context, origin string, uploadStart, uploadEnd int64, ticket []byte) (*logCheckpoint, error) {
	l, ok := w.stateForOrigin(origin)
	if !ok {
		return nil, errUnknownLog
	}
	if !w.originIsMirrored(origin) || w.c.MirrorKey == nil {
		return nil, errNotMirrored
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.nextEntry == -1 {
		return nil, errNotStarted
	}
	mirrorCheckpoint, nextEntry := l.mirror, l.nextEntry
	pendingCheckpoint, err := l.pendingLocked()
	if err != nil {
		return nil, err
	}

	if mirrorCheckpoint.N > pendingCheckpoint.N {
		return nil, fmtErrorf("internal error: mirror checkpoint is ahead of pending checkpoint")
	}
	if mirrorCheckpoint.N > nextEntry {
		return nil, fmtErrorf("internal error: mirror checkpoint is ahead of next entry")
	}
	if nextEntry > pendingCheckpoint.N {
		return nil, fmtErrorf("internal error: next entry is ahead of pending checkpoint")
	}

	if uploadEnd < mirrorCheckpoint.N {
		return nil, w.mirrorConflict(pendingCheckpoint, nextEntry)
	}

	var resolved *logCheckpoint
	switch {
	case uploadEnd == pendingCheckpoint.N:
		if len(pendingCheckpoint.Receipt) == 0 {
			return nil, errNoReceipt
		}
		resolved = pendingCheckpoint
	case len(mirrorCheckpoint.Receipt) != 0 && uploadEnd == mirrorCheckpoint.N:
		resolved = mirrorCheckpoint
	case len(ticket) != 0:
		ticketCheckpoint, err := w.verifyTicket(origin, ticket)
		// Tickets minted from a receipt-less pending checkpoint also lack a receipt.
		if err == nil && uploadEnd == ticketCheckpoint.N && len(ticketCheckpoint.Receipt) != 0 {
			resolved = ticketCheckpoint
		}
	}
	if resolved == nil {
		return nil, w.mirrorConflict(pendingCheckpoint, nextEntry)
	}

	excessEntries := min(uploadEnd, nextEntry) - uploadStart
	if uploadStart > nextEntry || excessEntries > 8*256 {
		if nextEntry <= uploadEnd {
			// upload_end was valid and has entries left to upload, so return it
			// in the mirror-info, letting the client retry without recomputing
			// subtree consistency proofs.
			return nil, w.mirrorConflict(resolved, nextEntry)
		}
		// All entries up to upload_end are already uploaded, so point the
		// client at the current pending checkpoint.
		return nil, w.mirrorConflict(pendingCheckpoint, nextEntry)
	}

	return resolved, nil
}

func (w *Witness) mirrorConflict(pending *logCheckpoint, nextEntry int64) error {
	// Encrypt the ticket so the receipt stays opaque to clients and tickets are
	// invalidated on restart.
	plaintext := binary.BigEndian.AppendUint16(nil, uint16(len(pending.Receipt)))
	plaintext = append(plaintext, pending.Receipt...)
	plaintext = append(plaintext, pending.Bytes...)

	nonce := make([]byte, xaes256gcm.NonceSize,
		xaes256gcm.NonceSize+len(plaintext)+xaes256gcm.Overhead)
	rand.Read(nonce)
	ticket := w.ticketAEAD.Seal(nonce, nonce, plaintext, w.ticketAD(pending.Origin))

	return &mirrorConflictError{pending: pending.N, next: nextEntry, ticket: ticket}
}

func (w *Witness) ticketAD(origin string) []byte {
	name := w.c.MirrorKey.Verifier().Name()
	ad := make([]byte, 0, 1+len(name)+len(origin))
	ad = append(ad, byte(len(name)))
	ad = append(ad, name...)
	ad = append(ad, origin...)
	return ad
}

func (w *Witness) mirrorConflictNext(ctx context.Context, resolved *logCheckpoint) error {
	l, ok := w.stateForOrigin(resolved.Origin)
	if !ok {
		return fmtErrorf("internal error: lock not found for known log")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.nextEntry == -1 {
		return fmtErrorf("internal error: mirror not started")
	}
	if l.nextEntry <= resolved.N {
		// The client can continue the upload with the proofs it computed.
		return w.mirrorConflict(resolved, l.nextEntry)
	}
	// The next entry moved past the checkpoint the client was using, send a
	// fresh pending checkpoint.
	pending, err := l.pendingLocked()
	if err != nil {
		return err
	}
	return w.mirrorConflict(pending, l.nextEntry)
}

func (w *Witness) verifyTicket(origin string, ticket []byte) (*logCheckpoint, error) {
	if len(ticket) < xaes256gcm.NonceSize {
		return nil, errors.New("invalid ticket: too short")
	}
	nonce := ticket[:xaes256gcm.NonceSize]
	ciphertext := ticket[xaes256gcm.NonceSize:]
	plaintext, err := w.ticketAEAD.Open(nil, nonce, ciphertext, w.ticketAD(origin))
	if err != nil {
		return nil, errors.New("invalid ticket: decryption failed")
	}
	if len(plaintext) < 2 {
		return nil, errors.New("internal error: can't parse ticket")
	}
	receiptLen, rest := int(binary.BigEndian.Uint16(plaintext)), plaintext[2:]
	if len(rest) < receiptLen {
		return nil, errors.New("internal error: can't parse ticket")
	}
	receipt, checkpoint := rest[:receiptLen], rest[receiptLen:]

	// We don't rely on XAES-256-GCM for split-view protection: we re-verify
	// the log signature here, and MirrorKey verifies the receipt before signing.
	c, err := w.parseCheckpoint(origin, checkpoint)
	if err != nil {
		return nil, err
	}
	c.Receipt = receipt
	return c, nil
}

func (w *Witness) processAddEntriesPackages(ctx context.Context, r io.Reader, uploadStart, uploadEnd int64, pending *logCheckpoint) error {
	if uploadEnd != pending.N {
		return fmtErrorf("internal error: upload end does not match pending checkpoint size: %d != %d", uploadEnd, pending.N)
	}

	if uploadStart == uploadEnd {
		return nil
	}

	roundedStart := uploadStart - (uploadStart % 256)
	roundedEnd := (uploadEnd + 255) / 256 * 256
	numPackages := (roundedEnd - roundedStart) / 256

	// Use the [0, roundedStart) tree as the base of an overlay, so we can
	// easily add entries sequentially.
	//
	// Hashes in the [0, roundedStart) tree are served from the backend without
	// authentication. This is ok because they are used only to compute tilesCache to
	// commit back to the backend, where the backend could obviously change
	// them. (We wouldn't have a tree root to authenticate them against anyway.)
	tilesCache := make(map[tlog.Tile][]byte)
	hashReader := torchwood.NewHashReaderOverlay(roundedStart,
		tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
			hashes := make([]tlog.Hash, 0, len(indexes))
			for _, id := range indexes {
				t := tlog.TileForIndex(torchwood.TileHeight, id)
				// Widen the tile to its width in the [0, roundedStart) tree,
				// which we can expect to exist in the backend.
				roundedStartAtLevel := roundedStart >> (t.H * t.L)
				t.W = int(min(roundedStartAtLevel-(t.N<<t.H), 256))
				data, ok := tilesCache[t]
				if !ok {
					key := "mirror/" + OriginHash(pending.Origin) + "/" + torchwood.TilePath(t)
					var err error
					data, err = w.c.Backend.Fetch(ctx, key)
					if err != nil {
						return nil, fmt.Errorf("failed to fetch tile %q: %w", key, err)
					}
					tilesCache[t] = data
				}
				h, err := tlog.HashFromTile(t, data, id)
				if err != nil {
					return nil, fmt.Errorf("failed to read hash %d from tile: %w", id, err)
				}
				hashes = append(hashes, h)
			}
			return hashes, nil
		}),
	)

	for i := range numPackages {
		tileStart := roundedStart + i*256
		start := max(uploadStart, tileStart)
		end := min(uploadEnd, tileStart+256)

		if testingOnlyBeforeAddEntriesPackage != nil {
			testingOnlyBeforeAddEntriesPackage(start)
		}

		var entries [][]byte
		entryBytes := w.m.MirrorEntryBytes.WithLabelValues(pending.Origin)
		for range end - start {
			entry, err := readUint16LengthPrefixed(r)
			if err != nil {
				if i == 0 {
					return errMissingBody
				} else {
					return w.mirrorConflictNext(ctx, pending)
				}
			}
			entryBytes.Observe(float64(len(entry)))
			entries = append(entries, entry)
		}

		numHashes, err := readUint8(r)
		if err != nil {
			if i == 0 {
				return errMissingBody
			} else {
				return w.mirrorConflictNext(ctx, pending)
			}
		}
		if numHashes > 63 {
			return errBadRequest
		}

		var proof []tlog.Hash
		for range numHashes {
			var hash tlog.Hash
			if _, err := io.ReadFull(r, hash[:]); err != nil {
				if i == 0 {
					return errMissingBody
				} else {
					return w.mirrorConflictNext(ctx, pending)
				}
			}
			proof = append(proof, hash)
		}

		if err := w.processAddEntriesPackage(ctx, hashReader, entries, proof, tileStart, end, pending); err != nil {
			return err
		}
	}

	return nil
}

func (w *Witness) processAddEntriesPackage(ctx context.Context, hashReader *torchwood.HashReaderOverlay, entries [][]byte, proof torchwood.SubtreeProof, tileStart, end int64, pending *logCheckpoint) error {
	if len(entries) < int(end-tileStart) {
		var err error
		entries, err = w.completeTileFromBackend(ctx, pending.Origin, entries, tileStart, end)
		if err != nil {
			return fmtErrorf("failed to complete tile from backend: %w", err)
		}
	}

	for _, entry := range entries {
		if err := hashReader.AppendRecordHash(tlog.RecordHash(entry)); err != nil {
			return fmtErrorf("failed to append record hash: %w", err)
		}
	}
	subtreeHash, err := torchwood.SubtreeHash(tileStart, end, hashReader)
	if err != nil {
		return fmtErrorf("failed to produce subtree hash: %w", err)
	}
	if err := torchwood.CheckSubtree(proof, pending.N, pending.Hash,
		tileStart, end, subtreeHash); err != nil {
		return errInvalidProof
	}

	newTiles := tlog.NewTiles(torchwood.TileHeight, tileStart, end)
	for _, tile := range newTiles {
		if tile.L == 0 {
			dataTile := tile
			dataTile.L = -1
			if dataTile.N != tileStart/256 || dataTile.W != len(entries) {
				return fmtErrorf("internal error: data tile does not match expected tile start and width: %v, %d, %d", dataTile, tileStart/256, len(entries))
			}
			var data []byte
			for _, entry := range entries {
				data, err = torchwood.AppendTileEntry(data, entry)
				if err != nil {
					return fmtErrorf("failed to append tile entry: %w", err)
				}
			}
			backendKey := "mirror/" + OriginHash(pending.Origin) + "/" + torchwood.TilePath(dataTile)
			w.m.MirrorDataTileSize.WithLabelValues(pending.Origin).Observe(float64(len(data)))
			// Known issue: full data tiles are uploaded as immutable (see
			// optsDataTile), so a backend that enforces immutability rejects
			// re-uploading one with different bytes. We recompress the entries
			// on every add-entries, so if a crash-retry that re-uploads a full
			// tile straddles a change to the compression output (e.g. a Go
			// toolchain upgrade altering flate), the immutable comparison fails
			// and the upload errors until the tile is manually deleted.
			data, err = compress(data)
			if err != nil {
				return fmtErrorf("failed to compress data tile: %w", err)
			}
			w.m.MirrorDataTileGzipSize.WithLabelValues(pending.Origin).Observe(float64(len(data)))
			if err := w.c.Backend.Upload(ctx, backendKey, data, optsDataTile); err != nil {
				return fmtErrorf("failed to upload data tile %q: %w", backendKey, err)
			}
			w.m.MirrorTiles.WithLabelValues(pending.Origin, "false").Inc()
		}
		data, err := tlog.ReadTileData(tile, hashReader)
		if err != nil {
			return fmtErrorf("failed to read tile data: %w", err)
		}
		backendKey := "mirror/" + OriginHash(pending.Origin) + "/" + torchwood.TilePath(tile)
		if err := w.c.Backend.Upload(ctx, backendKey, data, optsHashTile); err != nil {
			return fmtErrorf("failed to upload tile %q: %w", backendKey, err)
		}
		w.m.MirrorTiles.WithLabelValues(pending.Origin, "false").Inc()
	}

	l, ok := w.stateForOrigin(pending.Origin)
	if !ok {
		return fmtErrorf("internal error: lock not found for known log")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if end > l.nextEntry {
		w.m.MirrorEntries.WithLabelValues(pending.Origin).Add(float64(end - l.nextEntry))
		w.m.MirrorNextEntry.WithLabelValues(pending.Origin).Set(float64(end))
		l.nextEntry = end
	}

	return nil
}

// completeTileFromBackend fetches leading entries from the backend to complete
// a tile when the client has an upload_start that is not 256-aligned.
//
// The returned entries will be authenticated along with the client-submitted
// ones.
func (w *Witness) completeTileFromBackend(ctx context.Context, origin string, entries [][]byte, tileStart, end int64) ([][]byte, error) {
	tile := tlog.Tile{
		H: torchwood.TileHeight,
		L: -1, // data tile
		N: tileStart / 256,
		W: 256,
	}

	// We need the nextEntry to know which tile is available in the backend: if
	// it's at least tileStart+256, we can fetch the full tile, otherwise we
	// need to fetch the partial tile implied by nextEntry.
	//
	// The tile implied by the next entry is always available in the backend: it
	// was uploaded either by the entry package that ended at the next entry, or
	// by [Witness.ensureCutTiles] when a mid-tile mirror checkpoint was
	// committed (which the next entry resets to on restart).
	nextEntry, err := w.nextEntryForOrigin(origin)
	if err != nil {
		return nil, fmtErrorf("failed to get next entry for origin %q: %w", origin, err)
	}
	if nextEntry <= tileStart {
		return nil, fmtErrorf("internal error: next entry is not after tile start: %d <= %d", nextEntry, tileStart)
	}
	if nextEntry < tileStart+256 {
		tile.W = int(nextEntry - tileStart)
	}

	backendKey := "mirror/" + OriginHash(origin) + "/" + torchwood.TilePath(tile)
	data, err := fetchAndDecompress(ctx, w.c.Backend, backendKey)
	if err != nil {
		return nil, fmtErrorf("failed to fetch and decompress tile %q: %w", backendKey, err)
	}

	need := int(end-tileStart) - len(entries)
	allEntries := make([][]byte, 0, need+len(entries))
	for range need {
		var entry []byte
		entry, data, err = torchwood.ReadTileEntry(data)
		if err != nil {
			return nil, fmtErrorf("failed to read entry from tile %q: %w", backendKey, err)
		}
		allEntries = append(allEntries, entry)
	}
	allEntries = append(allEntries, entries...)
	return allEntries, nil
}

// processAddEntriesCommit commits c as the mirror checkpoint in LockBackend,
// cosigns it with MirrorKey, and publishes it to Backend. Callers must have
// already uploaded all entries up to c.N.
//
// c comes from [Witness.processAddEntriesMetadata] and therefore carries a
// valid receipt from this process, allowing MirrorKey to sign it even if View
// has since advanced.
func (w *Witness) processAddEntriesCommit(ctx context.Context, c *logCheckpoint) ([]byte, error) {
	l, ok := w.stateForOrigin(c.Origin)
	if !ok {
		return nil, fmtErrorf("internal error: lock not found for known log")
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.nextEntry < c.N {
		return nil, fmtErrorf("internal error: next entry is behind upload end")
	}
	if c.N < l.mirror.N {
		// A concurrent request committed a larger checkpoint.
		pending, err := l.pendingLocked()
		if err != nil {
			return nil, err
		}
		return nil, w.mirrorConflict(pending, l.nextEntry)
	}

	if err := w.ensureCutTiles(ctx, c, l.nextEntry); err != nil {
		return nil, fmtErrorf("internal error: failed to ensure checkpoint cut tiles: %w", err)
	}

	// Update LockBackend before signing so that a failed write leaves MirrorKey
	// able to re-sign the previous mirror checkpoint.
	//
	// We also run Replace when c equals the current mirror checkpoint: the CAS
	// fails if another process has already advanced the row, preventing
	// MirrorKey from issuing a newer timestamp on a smaller checkpoint.
	//
	// Here we partially defeat the compare-and-swap semantics of the
	// LockBackend, but it's always ok to commit a mirror checkpoint of
	// size next_entry, which we checked above.
	lock, err := w.c.Lock.Replace(ctx, l.mirrorLock, c.Bytes)
	if err != nil {
		// Reload in case the write actually succeeded or another process
		// advanced the row.
		if err := w.loadMirrorLocked(ctx, l); err != nil {
			w.c.Log.ErrorContext(ctx, "failed to reload mirror checkpoint",
				"origin", c.Origin, "err", err)
		}
		return nil, fmtErrorf("internal error: failed to store new checkpoint: %w", err)
	}
	l.mirrorLock = lock
	// Retain c's receipt so MirrorKey can refresh this mirror checkpoint's
	// cosignature even after View moves on.
	l.mirror = c
	w.m.MirrorSize.WithLabelValues(c.Origin).Set(float64(c.N))

	sig, err := w.c.MirrorKey.SignCheckpoint(ctx, c.Origin, c.Tree, c.Receipt)
	if err != nil {
		return nil, fmtErrorf("internal error: failed to sign note")
	}

	// As in [Witness.updateCheckpoint], publish a re-encoded checkpoint with
	// the verified log signatures.
	signed := marshalNote(c.String(), append(slices.Clone(c.LogSigs), sig)...)
	backendKey := w.c.MirrorPath + "/" + OriginHash(c.Origin) + "/checkpoint"
	if err := w.c.Backend.Upload(ctx, backendKey, signed, optsCheckpoint); err != nil {
		return nil, fmtErrorf("internal error: failed to upload new checkpoint to backend: %w", err)
	}

	return signatureLines(sig), nil
}

// ensureCutTiles makes sure the partial hash and data tiles cut at pending.N
// are available in the backend before the mirror checkpoint is signed, so the
// tree of size pending.N is fully servable per c2sp.org/tlog-tiles, and so
// [Witness.completeTileFromBackend] can fetch the cut tile after a restart
// resets the next entry to the mirror checkpoint.
func (w *Witness) ensureCutTiles(ctx context.Context, pending *logCheckpoint, nextEntry int64) error {
	cutW := int(pending.N % 256)
	if cutW == 0 {
		return nil
	}
	tileStart := pending.N - int64(cutW)
	hashTile := tlog.Tile{H: torchwood.TileHeight, L: 0, N: tileStart / 256, W: cutW}
	hashKey := "mirror/" + OriginHash(pending.Origin) + "/" + torchwood.TilePath(hashTile)
	if _, err := w.c.Backend.Fetch(ctx, hashKey); err == nil {
		return nil
	}

	widestTile := hashTile
	widestTile.L = -1
	widestTile.W = int(min(nextEntry-tileStart, 256))
	widestKey := "mirror/" + OriginHash(pending.Origin) + "/" + torchwood.TilePath(widestTile)
	data, err := fetchAndDecompress(ctx, w.c.Backend, widestKey)
	if err != nil {
		return fmtErrorf("failed to fetch and decompress tile %q: %w", widestKey, err)
	}
	var cutData, cutHashes []byte
	for range cutW {
		var entry []byte
		entry, data, err = torchwood.ReadTileEntry(data)
		if err != nil {
			return fmtErrorf("failed to read entry from tile %q: %w", widestKey, err)
		}
		cutData, err = torchwood.AppendTileEntry(cutData, entry)
		if err != nil {
			return fmtErrorf("failed to append tile entry: %w", err)
		}
		h := tlog.RecordHash(entry)
		cutHashes = append(cutHashes, h[:]...)
	}

	dataTile := hashTile
	dataTile.L = -1
	w.m.MirrorDataTileSize.WithLabelValues(pending.Origin).Observe(float64(len(cutData)))
	cutData, err = compress(cutData)
	if err != nil {
		return fmtErrorf("failed to compress data tile: %w", err)
	}
	w.m.MirrorDataTileGzipSize.WithLabelValues(pending.Origin).Observe(float64(len(cutData)))
	dataKey := "mirror/" + OriginHash(pending.Origin) + "/" + torchwood.TilePath(dataTile)
	if err := w.c.Backend.Upload(ctx, dataKey, cutData, optsDataTile); err != nil {
		return fmtErrorf("failed to upload data tile %q: %w", dataKey, err)
	}
	w.m.MirrorTiles.WithLabelValues(pending.Origin, "true").Inc()

	if err := w.c.Backend.Upload(ctx, hashKey, cutHashes, optsHashTile); err != nil {
		return fmtErrorf("failed to upload tile %q: %w", hashKey, err)
	}
	w.m.MirrorTiles.WithLabelValues(pending.Origin, "true").Inc()

	return nil
}

func readUint8LengthPrefixed(r io.Reader) ([]byte, error) {
	n, err := readUint8(r)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func readUint16LengthPrefixed(r io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(length[:])
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func readUint64(r io.Reader) (int64, error) {
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	n := binary.BigEndian.Uint64(buf[:])
	if n > math.MaxInt64 {
		return 0, fmt.Errorf("uint64 value %d overflows int64", n)
	}
	return int64(n), nil
}

func readUint8(r io.Reader) (uint8, error) {
	var buf [1]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	return buf[0], nil
}

func parseLogList(logList []byte) ([]Log, error) {
	var logs []Log
	var sawHeader bool
	var vkey, origin string
	finalizeLogEntry := func() {
		if vkey == "" {
			// The list may be empty.
			return
		}
		defer func() {
			vkey = ""
			origin = ""
		}()
		v, err := newLogVerifier(vkey)
		if err != nil {
			// Invalid vkey, skip.
			return
		}
		if origin == "" {
			origin = v.Name()
		}
		if slices.ContainsFunc(logs, func(l Log) bool { return l.Origin == origin }) {
			// Duplicate origin, skip.
			return
		}
		logs = append(logs, Log{Origin: origin, VKey: vkey})
	}
	for line := range strings.Lines(string(logList)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			// Comment line, skip.
			continue
		}
		if line == "" {
			// Empty line, skip.
			continue
		}
		if !sawHeader {
			// First non-comment, non-empty line is the header.
			if line != "logs/v0" {
				return nil, fmt.Errorf("invalid log list header: %q", line)
			}
			sawHeader = true
			continue
		}
		key, value, _ := strings.Cut(line, " ")
		if vkey == "" && key != "vkey" {
			return nil, fmt.Errorf("expected vkey entry, got %q", line)
		}
		switch key {
		case "vkey":
			finalizeLogEntry()
			if value == "" {
				return nil, fmt.Errorf("empty vkey entry")
			}
			vkey = value
		case "origin":
			origin = value
		default:
			// Unknown key, ignore.
		}
	}
	finalizeLogEntry()
	return logs, nil
}

// newLogVerifier returns a note.Verifier for the given vkey string, or an error
// if the vkey is invalid.
//
// It supports regular (not cosignature) Ed25519 keys, and ML-DSA-44 cosignature
// keys, which are the ones that logs can be expected to use. (Ed25519 log
// signatures and cosignatures were split because we did not have the foresight
// to include a timestamp in the original Ed25519 signatures.)
func newLogVerifier(vkey string) (note.Verifier, error) {
	v1, err1 := note.NewVerifier(vkey)
	if err1 == nil {
		return v1, nil
	}
	v2, err2 := torchwood.NewCosignatureVerifier(vkey)
	if err2 != nil {
		return nil, fmt.Errorf("invalid vkey: %v / %v", err1, err2)
	}
	switch v2.PublicKey().(type) {
	case *mldsa.PublicKey:
		return v2, nil
	case ed25519.PublicKey:
		return nil, fmt.Errorf("Ed25519 cosignature keys are not supported for logs")
	default:
		return nil, fmt.Errorf("unsupported cosignature key type: %T", v2.PublicKey())
	}
}

func compress(data []byte) ([]byte, error) {
	b := &bytes.Buffer{}
	w := gzip.NewWriter(b)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

const maxCompressRatio = 100

func fetchAndDecompress(ctx context.Context, backend ctlog.Backend, key string) ([]byte, error) {
	data, err := backend.Fetch(ctx, key)
	if err != nil {
		return nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	maxSize := int64(len(data)) * maxCompressRatio
	b, err := io.ReadAll(io.LimitReader(r, maxSize))
	if err != nil {
		return nil, err
	}
	if len(b) == int(maxSize) {
		return nil, fmt.Errorf("decompressed data hit maximum size of %d bytes", maxSize)
	}
	return b, nil
}
