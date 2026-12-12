// Package cosigners reads and fetches the list of Merkle Tree Certificate
// cosigners published by the Chrome Quantum-resistant Root Program, for a
// mirror to learn the issuance logs it has to mirror.
//
// A list is made of two files: cosigners.json lists the cosigners;
// cosigners.pem has the keys, as PUBLIC KEY blocks.
package cosigners

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"

	"filippo.io/torchwood"
)

// The names of the two files of a list.
const (
	jsonFile = "cosigners.json"
	pemFile  = "cosigners.pem"
)

// The realms of a cosigner.
const (
	PubliclyTrusted         = "PUBLICLY_TRUSTED"
	UntrustedValidationOnly = "UNTRUSTED_VALIDATION_ONLY"
)

// MaxLogNumber is the highest number of an issuance log. See the Chrome
// Quantum-resistant Root Program Policy, Section 2.5.1.3.
const MaxLogNumber = 5

// An Issuer is a CA cosigner of a [List].
type Issuer struct {
	// ID is the cosigner ID, such as "32473.1". The cosigner is named
	// "oid/1.3.6.1.4.1." followed by the ID.
	ID string

	// Verifier is the ML-DSA-44 key of the cosigner, with its name.
	Verifier *torchwood.CosignatureVerifier

	// Prefix is the URL prefix of the issuance logs of the CA, such as
	// "https://ca.example.com/logs".
	Prefix string

	// Realm is [PubliclyTrusted], [UntrustedValidationOnly], or empty if the
	// list has no realm for the issuer.
	Realm string

	// MinLogNumber is the number of the first issuance log of the CA that is
	// still in use, from 1 to [MaxLogNumber].
	MinLogNumber int

	// SafeToPruneBefore is the serial number of the first entry that can't be
	// pruned yet. See [Issuer.Logs].
	SafeToPruneBefore int64
}

// A Log is an issuance log of an [Issuer].
type Log struct {
	// Origin is the origin of the log, such as "oid/1.3.6.1.4.1.32473.1.0.2".
	Origin string

	// Prefix is the c2sp.org/tlog-tiles URL prefix of the log, such as
	// "https://ca.example.com/logs/2".
	Prefix string

	// MinIndex is the index of the first entry that can't be pruned yet. It
	// is math.MaxInt64 if the whole log can be pruned.
	MinIndex int64
}

// Logs returns the issuance logs of the CA, numbered from MinLogNumber to
// [MaxLogNumber]. A CA switches to the next log number if a log fails, so the
// logs with the higher numbers usually don't exist.
//
// A serial number is the number of a log, shifted left by 48 bits, followed
// by the index of an entry. The entries with a serial number lower than
// SafeToPruneBefore can be pruned.
func (i *Issuer) Logs() []Log {
	var logs []Log
	for n := i.MinLogNumber; n <= MaxLogNumber; n++ {
		log := Log{
			Origin: i.Verifier.Name() + ".0." + strconv.Itoa(n),
			Prefix: i.Prefix + "/" + strconv.Itoa(n),
		}
		switch pruned := i.SafeToPruneBefore >> 48; {
		case pruned > int64(n):
			log.MinIndex = math.MaxInt64
		case pruned == int64(n):
			log.MinIndex = i.SafeToPruneBefore & (1<<48 - 1)
		}
		logs = append(logs, log)
	}
	return logs
}

// A List is a list of cosigners. Only its issuers are read.
type List struct {
	// Issuers are the issuers, in the order of the list.
	Issuers []Issuer

	// Skipped has an error for each issuer entry that is not in Issuers,
	// because it is invalid or its key is missing.
	Skipped []error
}

// oidPrefix is prepended to a cosigner ID to make the name of the cosigner.
const oidPrefix = "oid/1.3.6.1.4.1."

// Parse parses the two files of a list.
//
// An issuer entry that can't be used goes in [List.Skipped], and doesn't fail
// the whole list, so that a mistake in one entry doesn't affect the others.
func Parse(jsonData, pemData []byte) (*List, error) {
	var file struct {
		Issuers []struct {
			BaseID            string `json:"base_id"`
			BaseURL           string `json:"base_url"`
			Type              string `json:"type"`
			Realm             string `json:"realm"`
			KeySHA256         string `json:"key_sha256"`
			MinLogNumber      int    `json:"min_log_number"`
			SafeToPruneBefore int64  `json:"safe_to_prune_before"`
		} `json:"issuers"`
	}
	if err := json.Unmarshal(jsonData, &file); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", jsonFile, err)
	}

	keys := make(map[[sha256.Size]byte][]byte)
	rest := pemData
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			if bytes.Contains(rest, []byte("-----BEGIN")) {
				return nil, fmt.Errorf("invalid %s: malformed PEM block", pemFile)
			}
			break
		}
		if b.Type == "PUBLIC KEY" {
			keys[sha256.Sum256(b.Bytes)] = b.Bytes
		}
	}

	l := &List{}
	count := make(map[string]int)
	for _, e := range file.Issuers {
		count[e.BaseID]++
	}
	for i, e := range file.Issuers {
		skip := func(format string, args ...any) {
			err := fmt.Errorf(format, args...)
			l.Skipped = append(l.Skipped, fmt.Errorf("issuer %d (%q): %w", i, e.BaseID, err))
		}
		if !validID(e.BaseID) {
			skip("invalid base_id")
			continue
		}
		if count[e.BaseID] > 1 {
			skip("base_id is used by %d issuers", count[e.BaseID])
			continue
		}
		if e.Type != "" && e.Type != "ISSUER" {
			skip("type is %q", e.Type)
			continue
		}
		hash, err := hex.DecodeString(e.KeySHA256)
		if err != nil || len(hash) != sha256.Size {
			skip("invalid key_sha256 %q", e.KeySHA256)
			continue
		}
		spki, ok := keys[[sha256.Size]byte(hash)]
		if !ok {
			skip("key %s is not in %s", e.KeySHA256, pemFile)
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(spki)
		if err != nil {
			skip("invalid key %s: %w", e.KeySHA256, err)
			continue
		}
		key, ok := pub.(*mldsa.PublicKey)
		if !ok {
			skip("key %s is a %T, not an ML-DSA key", e.KeySHA256, pub)
			continue
		}
		v, err := torchwood.NewCosignatureVerifierFromKey(oidPrefix+e.BaseID, key)
		if err != nil {
			skip("key %s: %w", e.KeySHA256, err)
			continue
		}
		prefix := strings.TrimSuffix(e.BaseURL, "/")
		if u, err := url.Parse(prefix); err != nil || u.Scheme != "https" || u.Host == "" ||
			u.RawQuery != "" || u.Fragment != "" {
			skip("invalid base_url %q", e.BaseURL)
			continue
		}
		// The first log is the default.
		minLogNumber := e.MinLogNumber
		if minLogNumber == 0 {
			minLogNumber = 1
		}
		if minLogNumber < 1 || minLogNumber > MaxLogNumber {
			skip("invalid min_log_number %d", e.MinLogNumber)
			continue
		}
		if e.SafeToPruneBefore < 0 {
			skip("invalid safe_to_prune_before %d", e.SafeToPruneBefore)
			continue
		}
		l.Issuers = append(l.Issuers, Issuer{
			ID:                e.BaseID,
			Verifier:          v,
			Prefix:            prefix,
			Realm:             e.Realm,
			MinLogNumber:      minLogNumber,
			SafeToPruneBefore: e.SafeToPruneBefore,
		})
	}
	return l, nil
}

// validID reports whether s is a cosigner ID: decimal numbers of at most 31
// bits, without leading zeros, separated by periods.
func validID(s string) bool {
	for c := range strings.SplitSeq(s, ".") {
		if c == "" || len(c) > 1 && c[0] == '0' || strings.ContainsFunc(c, isNotDigit) {
			return false
		}
		if n, err := strconv.ParseUint(c, 10, 64); err != nil || n > math.MaxInt32 {
			return false
		}
	}
	return true
}

func isNotDigit(r rune) bool { return r < '0' || r > '9' }
