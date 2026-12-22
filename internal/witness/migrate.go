package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/signer"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
)

// legacyMarker is prepended to each legacy LockBackend row as it is migrated,
// keeping the original bytes after the prefix so an interrupted migration can
// resume. Older Sunlight binaries fail to parse marked rows, preventing them
// from starting on a migrated database or cosigning past a migrated checkpoint.
const legacyMarker = "MIGRATED by filippo.io/sunlight/internal/witness.MigrateLegacy\n"

// legacyConfig decodes the stored witness config formats from Sunlight <= v0.12.0.
type legacyConfig struct {
	// Origins is the v0.12.0 format, where vkeys are stored in separate rows.
	Origins map[string]storedLog `json:"origins"`

	// LogMeta is the v0.9.0–v0.11.0 format, where vkeys are stored inline.
	LogMeta map[string]struct {
		Verifiers []string
		Mirror    bool
	} `json:"log_meta"`
}

// legacyLockKey computes the LockBackend key format used by Sunlight <= v0.12.0,
// which keyed witness rows by the Ed25519 public key instead of Config.ID.
func legacyLockKey(label string, key ed25519.PublicKey, item string) [sha256.Size]byte {
	h := sha256.New()
	h.Write(asn1.NullBytes)
	h.Write([]byte(label))
	h.Write(key)
	h.Write([]byte(item))
	return [sha256.Size]byte(h.Sum(nil))
}

// MigrateLegacy moves LockBackend state from a Sunlight <= v0.12.0 witness
// (keyed by legacyKey) to the Config.ID layout and imports each log's latest
// cosigned checkpoint as its head in config.View. Only config.ID, config.View,
// config.Lock, and config.Log are used; config.View must belong to s.
//
// Callers must run MigrateLegacy before opening any keys on config.View, or a
// key could sign a tree inconsistent with a checkpoint signed before the
// migration.
//
// MigrateLegacy does nothing if the new witness config row already exists or if
// no legacy config row exists for legacyKey. Because the new config row is
// written last, an interrupted migration can safely be retried on restart.
//
// Migration is one-way: each legacy row is marked in place so older Sunlight
// binaries can no longer parse it.
func MigrateLegacy(ctx context.Context, config *Config, s *signer.Software, legacyKey ed25519.PublicKey) error {
	// The new witness config row is written last; if it exists, migration is
	// already done.
	_, err := config.Lock.Fetch(ctx, backendKeyForConfig(config))
	if err == nil {
		return nil
	}
	if !errors.Is(err, ctlog.ErrLogNotFound) {
		return fmt.Errorf("couldn't fetch witness config from backend: %w", err)
	}

	// Retire the legacy config row first so older binaries can't start
	// mid-migration.
	configKey := legacyLockKey("witness config\n", legacyKey, "")
	if _, err := config.Lock.Fetch(ctx, configKey); errors.Is(err, ctlog.ErrLogNotFound) {
		return nil
	}
	configJSON, err := retireLegacyRow(ctx, config.Lock, configKey)
	if err != nil {
		return fmt.Errorf("couldn't retire legacy witness config: %w", err)
	}
	var legacy legacyConfig
	if err := json.Unmarshal(configJSON, &legacy); err != nil {
		return fmt.Errorf("couldn't parse legacy witness config: %w", err)
	}

	// Convert either legacy config format into storedConfig, collecting each
	// log's vkey by its hex-encoded SHA-256 hash.
	stored := &storedConfig{Logs: make(map[string]storedLog)}
	vkeys := make(map[string]string)
	for origin, l := range legacy.LogMeta {
		log := storedLog{Mirror: l.Mirror}
		for _, vkey := range l.Verifiers {
			hash := sha256.Sum256([]byte(vkey))
			vkeys[hex.EncodeToString(hash[:])] = vkey
			log.Keys = append(log.Keys, hex.EncodeToString(hash[:]))
		}
		stored.Logs[origin] = log
	}
	for origin, l := range legacy.Origins {
		for _, hash := range l.Keys {
			if _, ok := vkeys[hash]; ok {
				continue
			}
			h, err := hex.DecodeString(hash)
			if err != nil || len(h) != sha256.Size {
				return fmt.Errorf("legacy log %q has invalid key hash %q", origin, hash)
			}
			// Legacy log key rows don't need retiring: older binaries only look
			// them up after reading the legacy config row, which is already retired.
			row, err := config.Lock.Fetch(ctx, legacyLockKey("log key\n", legacyKey, string(h)))
			if err != nil {
				return fmt.Errorf("couldn't fetch key %q of legacy log %q: %w", hash, origin, err)
			}
			if sha256.Sum256(row.Bytes()) != [sha256.Size]byte(h) {
				return fmt.Errorf("stored key of legacy log %q doesn't match hash %q", origin, hash)
			}
			vkeys[hash] = string(row.Bytes())
		}
		stored.Logs[origin] = l
	}
	config.Log.InfoContext(ctx, "migrating legacy witness state", "id", config.ID, "logs", len(stored.Logs))

	for hash, vkey := range vkeys {
		h, _ := hex.DecodeString(hash)
		if err := createRow(ctx, config.Lock, backendKeyForLogKey(config, [sha256.Size]byte(h)), []byte(vkey)); err != nil {
			return fmt.Errorf("couldn't store log key %q: %w", hash, err)
		}
	}

	for _, origin := range slices.Sorted(maps.Keys(stored.Logs)) {
		l := stored.Logs[origin]
		var verifiers []note.Verifier
		for _, hash := range l.Keys {
			v, err := newLogVerifier(vkeys[hash])
			if err != nil {
				return fmt.Errorf("couldn't parse key %q of legacy log %q: %w", hash, origin, err)
			}
			verifiers = append(verifiers, v)
		}

		// Retire the legacy checkpoint row before importing into View so any
		// still-running legacy witness can't advance it further.
		latest, err := retireLegacyCheckpoint(ctx, config.Lock,
			legacyLockKey("witness log\n", legacyKey, origin), origin, verifiers)
		if err != nil {
			return fmt.Errorf("couldn't retire checkpoint of legacy log %q: %w", origin, err)
		}
		if latest != nil {
			if err := s.ImportHead(ctx, config.View, origin, latest.Tree); err != nil {
				return fmt.Errorf("couldn't import legacy log %q into the view: %w", origin, err)
			}
		}
		if !l.Mirror {
			continue
		}

		// Migrate the committed mirror checkpoint. The in-memory pending
		// checkpoint is not migrated; as after any restart, the log submits it
		// again before its next upload.
		mirror, err := retireLegacyCheckpoint(ctx, config.Lock,
			legacyLockKey("mirror log\n", legacyKey, origin), origin, verifiers)
		if err != nil {
			return fmt.Errorf("couldn't retire mirror checkpoint of legacy log %q: %w", origin, err)
		}
		if err := createRow(ctx, config.Lock, backendKeyForMirrorCheckpoint(config, origin), mirror.stored()); err != nil {
			return fmt.Errorf("couldn't store mirror checkpoint of log %q: %w", origin, err)
		}
	}

	newConfig, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("couldn't marshal witness config: %w", err)
	}
	if err := createRow(ctx, config.Lock, backendKeyForConfig(config), newConfig); err != nil {
		return fmt.Errorf("couldn't store witness config: %w", err)
	}
	config.Log.InfoContext(ctx, "migrated legacy witness state", "id", config.ID, "logs", len(stored.Logs))
	return nil
}

// retireLegacyRow marks key in LockBackend with legacyMarker if it isn't
// already marked, and returns the original bytes. Because Replace is a
// compare-and-swap, a succeeding call guarantees no legacy witness modified
// the row after we read it.
func retireLegacyRow(ctx context.Context, lock ctlog.LockBackend, key [sha256.Size]byte) ([]byte, error) {
	row, err := lock.Fetch(ctx, key)
	if err != nil {
		return nil, err
	}
	if contents, ok := bytes.CutPrefix(row.Bytes(), []byte(legacyMarker)); ok {
		return contents, nil
	}
	if _, err := lock.Replace(ctx, row, slices.Concat([]byte(legacyMarker), row.Bytes())); err != nil {
		return nil, err
	}
	return row.Bytes(), nil
}

type legacyCheckpoint struct {
	torchwood.Checkpoint
	logSigs []note.Signature
}

func (c *legacyCheckpoint) stored() []byte {
	if c == nil {
		return nil
	}
	return marshalNote(c.String(), c.logSigs...)
}

// retireLegacyCheckpoint retires a legacy checkpoint row and verifies its log
// signature, dropping any legacy witness or mirror cosignatures. It returns
// nil if the row is empty.
func retireLegacyCheckpoint(ctx context.Context, lock ctlog.LockBackend, key [sha256.Size]byte,
	origin string, verifiers []note.Verifier) (*legacyCheckpoint, error) {
	contents, err := retireLegacyRow(ctx, lock, key)
	if err != nil {
		return nil, err
	}
	if len(contents) == 0 {
		return nil, nil
	}
	// note.Open verifies only the log signatures in verifiers; legacy witness
	// and mirror cosignatures end up in n.UnverifiedSigs and are discarded.
	n, err := note.Open(contents, note.VerifierList(verifiers...))
	if err != nil {
		return nil, fmt.Errorf("couldn't open checkpoint: %w", err)
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return nil, fmt.Errorf("couldn't parse checkpoint: %w", err)
	}
	if c.Origin != origin {
		return nil, fmt.Errorf("checkpoint has origin %q", c.Origin)
	}
	return &legacyCheckpoint{Checkpoint: c, logSigs: n.Sigs}, nil
}

// createRow writes value at key, or succeeds if key already holds value (for
// example, when resuming an interrupted migration).
func createRow(ctx context.Context, lock ctlog.LockBackend, key [sha256.Size]byte, value []byte) error {
	createErr := lock.Create(ctx, key, value)
	row, err := lock.Fetch(ctx, key)
	if err != nil {
		return fmt.Errorf("%w (Create() error: %q)", err, createErr)
	}
	if !bytes.Equal(row.Bytes(), value) {
		return errors.New("row exists with different contents")
	}
	return nil
}
