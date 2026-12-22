package main

import (
	"crypto/mldsa"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"crawshaw.io/sqlite"
	"crawshaw.io/sqlite/sqlitex"
	"filippo.io/sunlight/internal/cosigners"
	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/signer"
	"filippo.io/sunlight/internal/witness"
	"filippo.io/torchwood"
)

// TestMTCIssuerLogs adds the MTC logs of a copy of the MTC cosigners list
// published by Chrome to a mirror.
func TestMTCIssuerLogs(t *testing.T) {
	ctx := t.Context()
	jsonData, err := os.ReadFile("../../internal/cosigners/testdata/cosigners.json")
	if err != nil {
		t.Fatal(err)
	}
	pemData, err := os.ReadFile("../../internal/cosigners/testdata/cosigners.pem")
	if err != nil {
		t.Fatal(err)
	}
	list, err := cosigners.Parse(jsonData, pemData)
	if err != nil {
		t.Fatal(err)
	}

	if logs := mtcIssuerLogs(list, cosigners.PubliclyTrusted); len(logs) != 0 {
		t.Errorf("got %d logs in the PUBLICLY_TRUSTED realm, want none", len(logs))
	}
	logs := mtcIssuerLogs(list, cosigners.UntrustedValidationOnly)
	// Nine issuers start at log 1, and one at log 3.
	if len(logs) != 9*5+3 {
		t.Fatalf("got %d logs, want %d", len(logs), 9*5+3)
	}
	var origins []string
	for _, log := range logs {
		if !log.Mirror {
			t.Errorf("log %q is not mirrored", log.Origin)
		}
		origins = append(origins, log.Origin)
	}
	slices.Sort(origins)

	path := filepath.Join(t.TempDir(), "checkpoints.db")
	conn, err := sqlite.OpenConn(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlitex.ExecTransient(conn,
		"CREATE TABLE checkpoints (logID BLOB PRIMARY KEY, body BLOB NOT NULL) STRICT", nil); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	lock, err := ctlog.NewSQLiteBackend(ctx, path, logger)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := ctlog.NewLocalBackend(ctx, t.TempDir(), logger)
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := torchwood.NewCosignatureSigner("example.com/mirror", mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	sgn := signer.NewSoftware(lock)
	view, err := sgn.View("https://example.com/mirror")
	if err != nil {
		t.Fatal(err)
	}
	key, err := sgn.Key(ctx, view, mirror, true)
	if err != nil {
		t.Fatal(err)
	}
	config := &witness.Config{
		ID:         "https://example.com/mirror",
		View:       view,
		MirrorKey:  key,
		MirrorPath: "mirror",
		Backend:    backend,
		Lock:       lock,
		Log:        logger,
	}
	w, err := witness.NewWitness(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AddLogs(ctx, mtcCosignersURL, logs); err != nil {
		t.Fatal(err)
	}
	if _, mirrored := w.Logs(); !slices.Equal(mirrored, origins) {
		t.Errorf("got mirrored logs %q, want %q", mirrored, origins)
	}

	// The logs are loaded again at the next start.
	w, err = witness.NewWitness(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, mirrored := w.Logs(); !slices.Equal(mirrored, origins) {
		t.Errorf("got mirrored logs %q after a restart, want %q", mirrored, origins)
	}
}
