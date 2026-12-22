// Command sunlight runs a Certificate Transparency log write-path server.
//
// A YAML config file is required (specified with -c, by default sunlight.yaml),
// the keys are documented in the [Config] type.
//
// If the command line flag -testcert is passed, ACME will be disabled and the
// certificate will be loaded from sunlight.pem and sunlight-key.pem.
//
// Metrics are exposed publicly at /metrics, and logs are written to stderr in
// human-readable format, and to stdout in JSON format.
//
// A private HTTP debug server is also started on a random port on localhost. It
// serves the net/http/pprof endpoints, the [heavyhitter] endpoints, the
// [ctlog.LimitedSourcesHandler] and [ctlog.RejectedSubmissionsHandler]
// endpoints, the [keylog] endpoints, and the [stdlog] endpoints.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"filippo.io/keygen"
	"filippo.io/mlockexe"
	"filippo.io/sunlight/internal/clientaddr"
	"filippo.io/sunlight/internal/cosigners"
	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/heavyhitter"
	"filippo.io/sunlight/internal/keylog"
	"filippo.io/sunlight/internal/reused"
	"filippo.io/sunlight/internal/signer"
	"filippo.io/sunlight/internal/stdlog"
	"filippo.io/sunlight/internal/witness"
	"filippo.io/torchwood"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/sync/errgroup"
	"gopkg.in/yaml.v3"
)

type Config struct {
	// Name is the display name for this Sunlight instance, used as the
	// HTML page title. Optional. If empty, the title defaults to "Sunlight".
	Name string

	// HomeHTML is the path to an HTML file whose contents are included in
	// the home page, between the introduction and the list of logs. It can
	// be used for operator branding and links. Optional.
	//
	// The contents are trusted and included without escaping. The file is
	// read once at startup.
	HomeHTML string

	// Listen are the addresses to listen on, e.g. ":443".
	Listen []string

	// TrustReverseProxy takes the client address from the X-Forwarded-For
	// header, as set by a reverse proxy, for rate limiting and metrics.
	// Optional. Every request must then go through the proxy, or clients could
	// choose their own address. Using a reverse proxy is not recommended.
	TrustReverseProxy bool

	// ACME configures how Sunlight automatically obtains certificates for its HTTPS
	// endpoints. Optional. If missing, Sunlight will listen for plain HTTP or h2c.
	ACME struct {
		// Cache is the path to the directory where keys and certificates will
		// be stored. It will be created if it doesn't already exist.
		Cache string

		// Hosts are extra names for which Sunlight will obtain a certificate,
		// beyond those configured as part of the SubmissionPrefix of logs and
		// witness. Optional.
		Hosts []string

		// Directory is an ACME directory URL to request a certificate from.
		// Defaults to Let's Encrypt Production. Optional.
		Directory string
	}

	// Checkpoints, ETagS3, or DynamoDB configure the global lock backend, which
	// stores the latest checkpoint for each log, with compare-and-swap semantics.
	//
	// Note that these are global as an extra safety measure: entries are keyed
	// by log ID (the hash of the public key), so even in case of
	// misconfiguration of the logs entries, even across different concurrent
	// instances of Sunlight, a log can't split.
	//
	// Only one of these can be set at the same time.

	// Checkpoints is the path to the SQLite file.
	//
	// The database must already exist to protect against accidental
	// misconfiguration. Create the table with:
	//
	//     $ sqlite3 checkpoints.db "CREATE TABLE checkpoints (logID BLOB PRIMARY KEY, body BLOB NOT NULL) STRICT"
	//
	Checkpoints string

	// ETagS3 is an S3-compatible object storage bucket that supports ETag on
	// both reads and writes, and If-Match on writes, such as Tigris.
	ETagS3 struct {
		// Region is the AWS region for the S3 bucket.
		Region string

		// Bucket is the name of the S3 bucket.
		Bucket string

		// Endpoint is the base URL the AWS SDK will use to connect to S3.
		Endpoint string
	}

	DynamoDB struct {
		// Region is the AWS region for the DynamoDB table.
		Region string

		// Table is the name of the DynamoDB table.
		//
		// The table must have a primary key named "logID" of type binary.
		Table string

		// Endpoint is the base URL the AWS SDK will use to connect to DynamoDB. Optional.
		Endpoint string
	}

	// Witnesses configures optional witness and mirror servers, backed by the
	// compare-and-swap backend.
	Witnesses []WitnessConfig

	// Witness configures a single witness (and optional mirror) in the legacy
	// v0.12.0 format. Cannot be set together with Witnesses.
	//
	// Deprecated: use Witnesses. Translated into a Witnesses entry with one
	// Ed25519-enabled cosigner and, if MirrorName is set, one mirror cosigner
	// sharing Secret with MonitoringPrefix + "/mirror/" and the default Path.
	// Legacy cosigners have no Inception date and bind missing keys on startup.
	Witness struct {
		// Name is the cosigner name.
		Name string

		// SubmissionPrefix is the full URL of the c2sp.org/tlog-witness
		// submission prefix of the witness. If not set, it defaults to
		// "https://" + Name.
		//
		// The HTTP server will serve the witness at this URL, and if ACME is
		// enabled, Sunlight will obtain a certificate for the host of this URL.
		SubmissionPrefix string

		// MonitoringPrefix is the full URL of the c2sp.org/tlog-witness
		// monitoring prefix of the witness.
		//
		// The HTTP server does NOT serve this endpoint. Instead, it must be
		// served from the S3 bucket or local directory, for example with
		// Skylight.
		//
		// If the mirror is enabled, its monitoring prefix will be
		//
		//    MonitoringPrefix + "/mirror/"
		//
		MonitoringPrefix string

		// Secret is the path to a file containing a secret seed from which the
		// witness's private key is derived. The file contents are used as HKDF
		// input and mixed with the Name. It must be exactly 32 bytes long.
		//
		// To generate a new seed or display the public key, run:
		//
		//   $ sunlight-keygen -f seed.bin -witness <name>
		//
		Secret string

		// LogLists are the HTTPS URLs or file paths of c2sp.org/tlog-list log
		// lists.
		//
		// Logs are pulled from the lists on startup, every 15 minutes, and on
		// SIGHUP. The lists can only add logs, never remove them or change
		// their public key.
		LogLists []string

		// S3Region is the AWS region for the S3 bucket.
		S3Region string

		// S3Bucket is the name of the S3 bucket. The S3Bucket + S3KeyPrefix
		// combination must be dedicated to this witness instance.
		//
		// Only one of S3Bucket or LocalDirectory can be set at the same time.
		S3Bucket string

		// S3Endpoint is the base URL the AWS SDK will use to connect to S3. Optional.
		S3Endpoint string

		// S3KeyPrefix is a prefix on all keys written to S3. Optional.
		//
		// S3 doesn't have directories, but using a prefix ending in a "/" is
		// going to be treated like a directory in many tools using S3.
		S3KeyPrefix string

		// LocalDirectory is the path to a local directory where the witness will
		// store its public data. It will be created if it doesn't already exist.
		//
		// Only one of S3Bucket or LocalDirectory can be set at the same time.
		LocalDirectory string

		// MirrorName is the cosigner name used for the mirror. If set, the
		// witness will also act as a c2sp.org/tlog-mirror.
		MirrorName string

		// MirrorLogLists are the HTTPS URLs or file paths of c2sp.org/tlog-list
		// log lists. Logs in these lists are allowed to use the mirror
		// endpoints.
		//
		// Logs are pulled from the lists on startup, every 15 minutes, and on
		// SIGHUP. The lists can only add logs, never remove them or change
		// their public key.
		//
		// Logs can appear in both these lists and LogLists, but their details
		// must be consistent.
		MirrorLogLists []string

		// MTCCosigners is the path to a local directory where the mirror
		// caches the MTC cosigners list published by the Chrome
		// Quantum-resistant Root Program. It will be created if it doesn't
		// already exist. Optional.
		//
		// If set, the mirror also mirrors the MTC logs: the issuance logs of
		// the CAs in the list whose realm is MTCRealm. The list is fetched
		// every hour.
		//
		// MTC logs are added before the logs of LogLists and MirrorLogLists.
		MTCCosigners string

		// MTCRealm is the realm of the CAs to mirror from the MTC cosigners
		// list, either "PUBLICLY_TRUSTED" or "UNTRUSTED_VALIDATION_ONLY".
		MTCRealm string
	}

	// BlockedSPKIs is a list of hex-encoded SHA-256 hashes of
	// SubjectPublicKeyInfo values. Submissions to any log that chain through a
	// certificate with one of these keys, including the root, are rejected.
	// Optional.
	BlockedSPKIs []string

	Logs []LogConfig
}

var defaultBlockedSPKIs = []string{
	"ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
	"49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
	"e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
	"5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
	"43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
	"63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
	"ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
	"92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
}

type LogConfig struct {
	// Name is the fully qualified log name for the checkpoint origin line, as a
	// schema-less URL.
	//
	// Deprecated: this should be omitted and must match SubmissionPrefix.
	Name string

	// ShortName is the short name for the log, used as a metrics and logs label.
	ShortName string

	// Inception is the creation date of the log, as an RFC 3339 date.
	//
	// On the inception date, the log will be created if it doesn't exist. After
	// that date, a non-existing log will be a fatal error. This assumes it is
	// due to misconfiguration, and prevents accidental forks.
	Inception string

	// Period is the time between sequence operations, as milliseconds.
	//
	// If a sequencing is still in progress when the next one is due, the next
	// one will be skipped.
	//
	// Defaults to 1000 milliseconds (1 second).
	Period int

	// HTTPHost is the host name for the HTTP endpoint of this log instance.
	//
	// Deprecated: this should be omitted and must match SubmissionPrefix.
	HTTPHost string

	// HTTPPrefix is the prefix for the HTTP endpoint of this log instance,
	// without trailing slash, but with a leading slash if not empty, and
	// without "/ct/v1" suffix.
	//
	// Deprecated: this should be omitted and must match SubmissionPrefix.
	HTTPPrefix string

	// SubmissionPrefix is the full URL of the c2sp.org/static-ct-api submission
	// prefix of the log.
	//
	// The HTTP server will serve the log at this URL, and if ACME is enabled,
	// Sunlight will obtain a certificate for the host of this URL.
	SubmissionPrefix string

	// MonitoringPrefix is the full URL of the c2sp.org/static-ct-api monitoring
	// prefix of the log.
	MonitoringPrefix string

	// Roots is the path to the accepted roots as a PEM file. They are reloaded
	// on SIGHUP from the same path (i.e. the config file itself is not
	// reloaded). Optional. Only one of CCADBRoots and Roots can be set.
	//
	// Note that the contents of this file are uploaded to Backend as-is.
	Roots string

	// CCADBRoots can be "trusted" or "testing". Optional. It defaults to
	// "trusted" if Roots is not set.
	//
	// If "trusted", the log will fetch accepted roots from the CCADB list of
	// CAs trusted by at least one of the CCADB root stores. If "testing", the
	// log will fetch CAs that have applied to at least one of the CCADB root
	// stores and are not part of the "trusted" list.
	//
	// The list is refreshed periodically and on SIGHUP, but roots are never
	// removed for the lifespan of a log.
	//
	// Any roots in the ExtraRoots file will be merged with the CCADB roots, and
	// the Google Merge Delay Monitor Root will be added automatically.
	CCADBRoots string

	// ExtraRoots is the path to a PEM file containing extra roots that are
	// merged with those fetched from CCADB. It is reloaded from the same path
	// when loading roots from CCADB (periodically and on SIGHUP). Optional.
	//
	// Once added, roots are never removed for the lifespan of a log.
	ExtraRoots string

	// CertificateProfile can be "tls" or "mark". Optional, defaults to "tls".
	//
	// A "tls" log requires submitted certificates to have the serverAuth EKU.
	//
	// A "mark" log requires submitted certificates to have the Verified Mark
	// Certificate EKU (1.3.6.1.5.5.7.3.31) instead. It must use Roots, and
	// omits intended_use from log.v3.json, since it is neither a production
	// nor a test TLS log.
	CertificateProfile string

	// Secret is the path to a file containing a secret seed from which the
	// log's private keys are derived. The file contents are used as HKDF input.
	// It must be exactly 32 bytes long.
	//
	// To generate a new seed or display the public key, run:
	//
	//   $ sunlight-keygen -f seed.bin
	//
	Secret string

	// Seed is a legacy name for the Secret field.
	//
	// Deprecated: use Secret instead.
	Seed string

	// Cache is the path to the SQLite deduplication cache file. It will be
	// created if it doesn't already exist.
	Cache string

	// PoolSize is the maximum number of chains pending in the sequencing pool.
	// Since the pool is sequenced every Period, it works as a qps limit. If the
	// pool is full, lower-priority entries will be evicted and replaced if
	// possible, and otherwise add-chain requests will be rejected with a 503.
	// Lower-priority entries are precertificates with NotBefore more than 48h
	// in the past, or certificates with an SCT extension. Zero means no limit.
	//
	// A single source (an IPv4 address or an IPv6 /64) can also make at most
	// 3 × PoolSize submissions of lower-priority entries that are already in the
	// log per minute. Once over that limit, every lower-priority submission
	// from the source is rate-limited at approximately 3 × PoolSize per minute.
	// All Tor exit relays, as listed by https://onionoo.torproject.org/ and
	// refreshed hourly, count together as the single source 100:0:0:70::/64,
	// all Cloudflare Workers as the single source 100:0:0:cf::/64, and other
	// Cloudflare egress addresses as the single source 100:0:0:cf1::/64.
	PoolSize int

	// S3Region is the AWS region for the S3 bucket.
	S3Region string

	// S3Bucket is the name of the S3 bucket. The S3Bucket + S3KeyPrefix
	// combination must be dedicated to this log instance.
	//
	// Only one of S3Bucket or LocalDirectory can be set at the same time.
	S3Bucket string

	// S3Endpoint is the base URL the AWS SDK will use to connect to S3. Optional.
	S3Endpoint string

	// S3KeyPrefix is a prefix on all keys written to S3. Optional.
	//
	// S3 doesn't have directories, but using a prefix ending in a "/" is
	// going to be treated like a directory in many tools using S3.
	S3KeyPrefix string

	// LocalDirectory is the path to a local directory where the log will store
	// its data. It must be dedicated to this specific log instance. It will
	// be created if it doesn't already exist.
	//
	// Only one of S3Bucket or LocalDirectory can be set at the same time.
	LocalDirectory string

	// NotAfterStart is the start of the validity range for certificates
	// accepted by this log instance, as and RFC 3339 date.
	NotAfterStart string

	// NotAfterLimit is the end of the validity range (not included) for
	// certificates accepted by this log instance, as and RFC 3339 date.
	NotAfterLimit string
}

// logInfo is used on the homepage and for /log.v3.json. The JSON schema is from
// https://www.gstatic.com/ct/log_list/v3/log_list_schema.json with additions from
// https://docs.google.com/document/d/1KIBO8OjTHcmf6e2OsEGYanovC9LWIQL6sS9N8XODmt4/edit.
type logInfo struct {
	// Fields from LogConfig, we don't embed the whole struct to avoid
	// accidentally exposing sensitive fields.
	Name             string `json:"description"`
	ShortName        string `json:"friendly_name"`
	SubmissionPrefix string `json:"submission_url"` // with trailing slash
	MonitoringPrefix string `json:"monitoring_url"` // with trailing slash
	RateLimit        int    `json:"-"`
	Interval         struct {
		NotAfterStart string `json:"start_inclusive"`
		NotAfterLimit string `json:"end_exclusive"`
	} `json:"temporal_interval"`

	// ID is the base64 encoded SHA-256 of the public key.
	ID string `json:"log_id"`

	// PublicKeyPEM, PublicKeyDER, and PublicKeyBase64 are the
	// SubjectPublicKeyInfo in various encodings.
	PublicKeyPEM    string `json:"-"`
	PublicKeyDER    []byte `json:"key"`
	PublicKeyBase64 string `json:"-"`

	// MMD is always 60 seconds but note that Sunlight logs have zero MMD.
	MMD int `json:"mmd"`

	// Fields from the "Operator-published CT Log Metadata" proposal.
	LogSpec         string          `json:"log_spec"`              // always "static-ct-api"
	MMDSeconds      int             `json:"mmd_seconds"`           // always 60, same as MMD
	TLSOnly         bool            `json:"tls_only,omitzero"`     // true, or absent for mark logs
	IntendedUse     string          `json:"intended_use,omitzero"` // "production" or "test"
	Status          string          `json:"status"`                // "active" or "readonly" or "inactive"
	StatusTimestamp string          `json:"status_timestamp"`
	PlannedChanges  []PlannedChange `json:"planned_changes,omitempty"`
	FinalTree       struct {        // only included for non-active logs
		RootHash  []byte `json:"sha256_root_hash"`
		Size      int64  `json:"tree_size"`
		Timestamp int64  `json:"timestamp"`
	} `json:"final_tree_head,omitzero"`
	SubmissionEndpoint struct {
		URL string `json:"url"`
	} `json:"submission_endpoint"`
	MonitoringEndpoint struct {
		URL string `json:"url"`
	} `json:"monitoring_endpoint"`
	Software struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"log_software"`
}

// mtcCosignersURL is the URL of the MTC cosigners list, for the homepage, log
// lines, and metrics.
const mtcCosignersURL = cosigners.PublishedURL + "/cosigners.json"

// mtcIssuerLogs returns the MTC logs for the mirror to mirror: the issuance
// logs of the CAs in the MTC cosigners list whose realm is realm.
func mtcIssuerLogs(list *cosigners.List, realm string) []witness.Log {
	var logs []witness.Log
	for _, issuer := range list.Issuers {
		if issuer.Realm != realm {
			continue
		}
		for _, log := range issuer.Logs() {
			logs = append(logs, witness.Log{
				Origin:   log.Origin,
				VKey:     issuer.Verifier.String(),
				Mirror:   true,
				MinIndex: log.MinIndex,
				Prefix:   log.Prefix,
			})
		}
	}
	return logs
}

type WitnessConfig struct {
	// SubmissionPrefix is the full URL of the c2sp.org/tlog-witness and
	// c2sp.org/tlog-mirror submission prefix.
	//
	// The HTTP server serves the witness at this URL, and if ACME is enabled,
	// Sunlight obtains a certificate for its host.
	//
	// SubmissionPrefix also identifies the witness state and signer view in
	// the compare-and-swap backend, and cosigner keys are permanently bound to
	// it on first use. It must never change.
	SubmissionPrefix string

	// Cosigners are c2sp.org/tlog-witness cosigners that sign checkpoints as
	// soon as they are verified consistent. Optional; at most one is supported.
	//
	// When empty, add-checkpoint returns an empty body (mirror-only mode).
	Cosigners []CosignerConfig

	// MonitoringPrefix is the full URL of the c2sp.org/tlog-witness monitoring
	// prefix for Cosigners.
	//
	// Sunlight does NOT serve this endpoint; serve it from the S3 bucket or
	// local directory (e.g., with Skylight).
	MonitoringPrefix string

	// LogLists are HTTPS URLs or file paths of c2sp.org/tlog-list log lists.
	//
	// Pulled on startup, every 15 minutes, and on SIGHUP. Lists can only add
	// logs, never remove them or change their public keys.
	LogLists []string

	// MirrorCosigners are c2sp.org/tlog-mirror cosigners that sign checkpoints
	// after the log's entries are stored. Optional; at most one is supported.
	MirrorCosigners []MirrorCosignerConfig

	// MirrorLogLists are HTTPS URLs or file paths of c2sp.org/tlog-list log
	// lists for logs allowed to use mirror endpoints.
	//
	// Pulled on startup, every 15 minutes, and on SIGHUP. Lists can only add
	// logs, never remove them or change their public keys. Logs may appear in
	// both LogLists and MirrorLogLists if their details match.
	MirrorLogLists []string

	// MTCCosigners is a local directory for caching the Chrome
	// Quantum-resistant Root Program MTC cosigners list. Created if it doesn't
	// exist. Optional.
	//
	// When set, the list is fetched hourly and the issuance logs of CAs in
	// MTCRealm are mirrored, added before LogLists and MirrorLogLists.
	MTCCosigners string

	// MTCRealm selects which CAs to mirror from the MTC cosigners list:
	// "PUBLICLY_TRUSTED" or "UNTRUSTED_VALIDATION_ONLY".
	MTCRealm string

	// S3Region is the AWS region for the S3 bucket.
	S3Region string

	// S3Bucket is the name of the S3 bucket. The S3Bucket + S3KeyPrefix
	// combination must be dedicated to this witness instance.
	//
	// Only one of S3Bucket or LocalDirectory can be set at the same time.
	S3Bucket string

	// S3Endpoint is the base URL the AWS SDK will use to connect to S3. Optional.
	S3Endpoint string

	// S3KeyPrefix is a prefix on all keys written to S3. Optional.
	//
	// S3 doesn't have directories, but using a prefix ending in a "/" is
	// going to be treated like a directory in many tools using S3.
	S3KeyPrefix string

	// LocalDirectory is the path to a local directory where the witness will
	// store its public data. It will be created if it doesn't already exist.
	//
	// Only one of S3Bucket or LocalDirectory can be set at the same time.
	LocalDirectory string

	// legacy marks entries translated from the deprecated [Config.Witness].
	legacy bool
}

type CosignerConfig struct {
	// Name is the cosigner name.
	Name string

	// Secret is the path to a file containing a secret seed from which the
	// cosigner's private keys are derived. The file contents are used as HKDF
	// input and mixed with the Name. It must be exactly 32 bytes long.
	//
	// To generate a new seed or display the public keys, run:
	//
	//   $ sunlight-keygen -f seed.bin -witness <name>
	//
	Secret string

	// Inception is the date the cosigner is created ("YYYY-MM-DD").
	//
	// Missing key-to-view bindings are only created on this date; on any other
	// date, Sunlight refuses to start rather than sign against an empty or
	// mismatched compare-and-swap backend.
	Inception string

	// Ed25519 enables an Ed25519 key alongside the ML-DSA-44 key. Removing it
	// retires the Ed25519 key.
	Ed25519 bool
}

type MirrorCosignerConfig struct {
	// Name is the cosigner name. Must differ from every name in Cosigners.
	Name string

	// Secret is the path to a file containing a secret seed from which the
	// cosigner's ML-DSA-44 private key is derived. The file contents are
	// used as HKDF input and mixed with the Name. It must be exactly 32
	// bytes long.
	//
	// To generate a new seed or display the public key, run:
	//
	//   $ sunlight-keygen -f seed.bin -mirror <name>
	//
	Secret string

	// Inception is the date the cosigner is created ("YYYY-MM-DD").
	// See [CosignerConfig.Inception].
	Inception string

	// MonitoringPrefix is the full URL of the c2sp.org/tlog-mirror monitoring
	// prefix for this cosigner.
	//
	// Sunlight does NOT serve this endpoint; serve it from the S3 bucket or
	// local directory (e.g., with Skylight).
	MonitoringPrefix string

	// Path is the subdirectory in S3 or LocalDirectory where this cosigner's
	// checkpoints and mirror.v0.json are stored. Required; must be a single
	// path element.
	//
	// Tiles are always stored under "mirror" so multiple mirror cosigners can
	// share them. When Path != "mirror", the server for MonitoringPrefix must
	// serve <MonitoringPrefix>/<origin hash>/tile/... from
	// mirror/<origin hash>/tile/...
	Path string
}

// witnessInfo is used for the homepage and for /witness.v0.json and /mirror.v0.json.
type witnessInfo struct {
	Name             string   `json:"name"`
	SubmissionPrefix string   `json:"submission_url"` // with trailing slash
	MonitoringPrefix string   `json:"monitoring_url"` // with trailing slash
	VerifierKeys     []string `json:"verifier_keys"`

	LogLists []string `json:"-"`
	Logs     []string `json:"-"`

	// PublicKeyDER and PublicKeyBase64 are the SubjectPublicKeyInfo.
	// They are only included for mirrors.
	PublicKeyDER    []byte `json:"key,omitempty"`
	PublicKeyBase64 string `json:"-"`

	// CosignerID is set if the Name has a oid/1.3.6.1.4.1. prefix.
	CosignerID string `json:"cosigner_id,omitempty"`

	Software struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"software"`
}

type PlannedChange struct {
	NewStatus     string `json:"new_status"`
	EffectiveDate string `json:"effective_date"`
	Comment       string `json:"comment,omitempty"`
}

//go:embed home.html
var homeHTML string
var homeTmpl = template.Must(template.New("home").Funcs(template.FuncMap{
	"timestamp":  func(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) },
	"originhash": witness.OriginHash,
}).Parse(homeHTML))

func main() {
	fs := flag.NewFlagSet("sunlight", flag.ExitOnError)
	configFlag := fs.String("c", "sunlight.yaml", "path to the config file")
	testCertFlag := fs.Bool("testcert", false, "use sunlight.pem and sunlight-key.pem instead of ACME")
	fs.Parse(os.Args[1:])

	logger := slog.New(stdlog.Handler)

	if locked, err := mlockexe.OnFault(); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		logger.Warn("failed to lock executable in memory", "locked", locked, "err", err)
	} else if err == nil {
		logger.Info("locked executable in memory", "bytes", locked)
	}

	http.HandleFunc("GET /debug/sourcelimit", ctlog.LimitedSourcesHandler)
	http.HandleFunc("GET /debug/rejected", ctlog.RejectedSubmissionsHandler)
	go func() {
		ln, err := net.Listen("tcp", "localhost:")
		if err != nil {
			logger.Error("failed to start debug server", "err", err)
		} else {
			logger.Info("debug server listening", "addr", ln.Addr())
			err := http.Serve(ln, nil)
			logger.Error("debug server exited", "err", err)
		}
	}()

	yml, err := os.ReadFile(*configFlag)
	if err != nil {
		fatalError(logger, "failed to read config file", "err", err)
	}
	c := &Config{}
	if err := yaml.Unmarshal(yml, c); err != nil {
		fatalError(logger, "failed to parse config file", "err", err)
	}

	var homeExtra template.HTML
	if c.HomeHTML != "" {
		html, err := os.ReadFile(c.HomeHTML)
		if err != nil {
			fatalError(logger, "failed to read HomeHTML file", "err", err)
		}
		homeExtra = template.HTML(html)
	}

	mux := http.NewServeMux()
	healthHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// TODO: print total certificates serialized in last 60s.
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("/health", healthHandler)

	metrics := prometheus.NewRegistry()
	metrics.MustRegister(collectors.NewGoCollector())
	metrics.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metricsHandler := promhttp.HandlerFor(metrics, promhttp.HandlerOpts{
		ErrorLog: slog.NewLogLogger(stdlog.Handler.WithAttrs(
			[]slog.Attr{slog.String("source", "metrics")},
		), slog.LevelWarn),
	})
	mux.Handle("/metrics", metricsHandler)
	sunlightMetrics := prometheus.WrapRegistererWithPrefix("sunlight_", metrics)

	buildInfo, _ := debug.ReadBuildInfo()
	buildVersion := buildInfo.Main.Version
	buildCommit := ""
	for _, s := range buildInfo.Settings {
		if s.Key == "vcs.revision" {
			buildCommit = s.Value
			break
		}
	}
	buildInfoGauge := prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "build_info",
			Help: "Build information about the running sunlight binary.",
		},
		[]string{"version", "commit"},
	)
	buildInfoGauge.WithLabelValues(buildVersion, buildCommit).Set(1)
	sunlightMetrics.MustRegister(buildInfoGauge)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveGroup, ctx := errgroup.WithContext(ctx)

	var db ctlog.LockBackend
	switch {
	case c.Checkpoints != "" && c.DynamoDB.Table != "" ||
		c.Checkpoints != "" && c.ETagS3.Bucket != "" ||
		c.DynamoDB.Table != "" && c.ETagS3.Bucket != "":
		fatalError(logger, "only one of Checkpoints, DynamoDB, or ETagS3 can be set at the same time")

	case c.Checkpoints != "":
		b, err := ctlog.NewSQLiteBackend(ctx, c.Checkpoints, logger)
		if err != nil {
			fatalError(logger, "failed to create SQLite checkpoint backend", "err", err)
		}
		sunlightMetrics.MustRegister(b.Metrics()...)
		db = b

	case c.DynamoDB.Table != "":
		b, err := ctlog.NewDynamoDBBackend(ctx,
			c.DynamoDB.Region, c.DynamoDB.Table, c.DynamoDB.Endpoint, logger)
		if err != nil {
			fatalError(logger, "failed to create DynamoDB backend", "err", err)
		}
		sunlightMetrics.MustRegister(b.Metrics()...)
		db = b

	case c.ETagS3.Bucket != "":
		b, err := ctlog.NewETagBackend(ctx,
			c.ETagS3.Region, c.ETagS3.Bucket, c.ETagS3.Endpoint, logger)
		if err != nil {
			fatalError(logger, "failed to create ETag S3 backend", "err", err)
		}
		sunlightMetrics.MustRegister(b.Metrics()...)
		db = b

	default:
		fatalError(logger, "neither Checkpoints nor DynamoDB are set, one must be used")
	}

	sequencerGroup, sequencerContext := errgroup.WithContext(ctx)

	var logsMu sync.RWMutex
	logs := make(map[string]logInfo) // short name => log info
	homeLogsInfo := func() []logInfo {
		logsMu.RLock()
		defer logsMu.RUnlock()
		return slices.SortedFunc(maps.Values(logs), func(a, b logInfo) int {
			return strings.Compare(a.ShortName, b.ShortName)
		})
	}
	logInfoForShortName := func(shortName string) (logInfo, bool) {
		logsMu.RLock()
		defer logsMu.RUnlock()
		li, ok := logs[shortName]
		return li, ok
	}
	setLogInfo := func(shortName string, li logInfo) {
		logsMu.Lock()
		defer logsMu.Unlock()
		logs[shortName] = li
	}
	var homeWitnesses, homeMirrors []func() witnessInfo
	homeHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var witnesses, mirrors []witnessInfo
		for _, info := range homeWitnesses {
			witnesses = append(witnesses, info())
		}
		for _, info := range homeMirrors {
			mirrors = append(mirrors, info())
		}
		if err := homeTmpl.Execute(w, struct {
			Title     string
			Extra     template.HTML
			Logs      []logInfo
			Witnesses []witnessInfo
			Mirrors   []witnessInfo
		}{
			Title:     cmp.Or(c.Name, "Sunlight"),
			Extra:     homeExtra,
			Logs:      homeLogsInfo(),
			Witnesses: witnesses,
			Mirrors:   mirrors,
		}); err != nil {
			logger.Error("failed to execute homepage template", "err", err)
		}
	})
	mux.Handle("/{$}", homeHandler)

	if len(c.Logs) > 0 {
		torExitFetches := prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "tor_exit_fetches_total",
				Help: "Tor exit list fetches, by outcome.",
			},
			[]string{"outcome"},
		)
		sunlightMetrics.MustRegister(torExitFetches)
		serveGroup.Go(func() error {
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				outcome, err := clientaddr.RefreshTorExits(ctx)
				torExitFetches.WithLabelValues(outcome).Inc()
				if err != nil {
					logger.Error("failed to load Tor exit list", "outcome", outcome, "err", err)
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-ticker.C:
				}
			}
		})
	}

	var blockedSPKIs [][32]byte
	for _, s := range slices.Concat(defaultBlockedSPKIs, c.BlockedSPKIs) {
		h, err := hex.DecodeString(s)
		if err != nil || len(h) != sha256.Size {
			fatalError(logger, "BlockedSPKIs entries must be hex-encoded SHA-256 hashes", "entry", s)
		}
		blockedSPKIs = append(blockedSPKIs, [32]byte(h))
	}

	var acmeHosts []string
	for _, lc := range c.Logs {
		if lc.ShortName == "" {
			fatalError(logger, "missing short name for log")
		}
		logger := slog.New(stdlog.Handler.WithAttrs([]slog.Attr{
			slog.String("log", lc.ShortName),
		}))
		if _, ok := logInfoForShortName(lc.ShortName); ok {
			fatalError(logger, "duplicate log short name")
		}

		var b ctlog.Backend
		switch {
		case lc.S3Bucket != "" && lc.LocalDirectory != "":
			fatalError(logger, "only one of S3Bucket or LocalDirectory can be set at the same time")
		case lc.S3Bucket != "":
			b, err = ctlog.NewS3Backend(ctx, lc.S3Region, lc.S3Bucket, lc.S3Endpoint, lc.S3KeyPrefix, logger)
			if err != nil {
				fatalError(logger, "failed to create backend", "err", err)
			}
		case lc.LocalDirectory != "":
			b, err = ctlog.NewLocalBackend(ctx, lc.LocalDirectory, logger)
			if err != nil {
				fatalError(logger, "failed to create backend", "err", err)
			}
		default:
			fatalError(logger, "neither S3Bucket nor LocalDirectory are set, one must be used")
		}

		if lc.Secret == "" && lc.Seed != "" {
			logger.Warn("using deprecated Seed field, use Secret instead")
			lc.Secret = lc.Seed
		}
		seed, err := os.ReadFile(lc.Secret)
		if err != nil {
			fatalError(logger, "failed to load seed", "err", err)
		}
		if len(seed) != 32 {
			fatalError(logger, "seed file must be exactly 32 bytes")
		}

		ecdsaSecret := make([]byte, 32)
		if _, err := io.ReadFull(hkdf.New(sha256.New, seed, []byte("sunlight"), []byte("ECDSA P-256 log key")), ecdsaSecret); err != nil {
			fatalError(logger, "failed to derive ECDSA secret", "err", err)
		}
		k, err := keygen.ECDSA(elliptic.P256(), ecdsaSecret)
		if err != nil {
			fatalError(logger, "failed to generate ECDSA key", "err", err)
		}

		mldsaSecret := make([]byte, mldsa.PrivateKeySize)
		if _, err := io.ReadFull(hkdf.New(sha256.New, seed, []byte("sunlight"), []byte("ML-DSA-44 log key")), mldsaSecret); err != nil {
			fatalError(logger, "failed to derive ML-DSA-44 key", "err", err)
		}
		wk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), mldsaSecret)
		if err != nil {
			fatalError(logger, "failed to generate ML-DSA-44 key", "err", err)
		}

		// Compare the checkpoint from the Backend with the one accessible over
		// the MonitoringPrefix, to catch misconfigurations. We ignore failures
		// to fetch from the backend, as the log might not exist yet.
		if exp, err := b.Fetch(ctx, "checkpoint"); err == nil &&
			!bytes.Equal(fetchCheckpoint(ctx, logger, lc.MonitoringPrefix), exp) {
			fatalError(logger, "checkpoints from Backend and MonitoringPrefix don't match")
		}

		notAfterStart, err := time.Parse(time.RFC3339, lc.NotAfterStart)
		if err != nil {
			fatalError(logger, "failed to parse NotAfterStart", "err", err)
		}
		notAfterLimit, err := time.Parse(time.RFC3339, lc.NotAfterLimit)
		if err != nil {
			fatalError(logger, "failed to parse NotAfterLimit", "err", err)
		}

		lc.SubmissionPrefix = strings.TrimSuffix(lc.SubmissionPrefix, "/")
		lc.MonitoringPrefix = strings.TrimSuffix(lc.MonitoringPrefix, "/")
		prefix, err := url.Parse(lc.SubmissionPrefix)
		if err != nil {
			fatalError(logger, "failed to parse SubmissionPrefix", "err", err)
		}
		if prefix.Scheme != "https" {
			fatalError(logger, "SubmissionPrefix must be an https URL", "prefix", lc.SubmissionPrefix)
		}
		if prefix.Host == "" {
			fatalError(logger, "SubmissionPrefix must have a host", "prefix", lc.SubmissionPrefix)
		}
		if lc.HTTPHost != "" && lc.HTTPHost != prefix.Host {
			fatalError(logger, "HTTPHost must match SubmissionPrefix host",
				"httpHost", lc.HTTPHost, "submissionPrefix", lc.SubmissionPrefix)
		}
		if lc.HTTPPrefix != "" && lc.HTTPPrefix != prefix.Path {
			fatalError(logger, "HTTPPrefix must match SubmissionPrefix path",
				"httpPrefix", lc.HTTPPrefix, "submissionPrefix", lc.SubmissionPrefix)
		}
		if lc.Name != "" && lc.Name != prefix.Host+prefix.Path {
			fatalError(logger, "Name must match SubmissionPrefix host and path",
				"name", lc.Name, "submissionPrefix", lc.SubmissionPrefix)
		}

		switch lc.CertificateProfile {
		case "", "tls":
		case "mark":
			if lc.Roots == "" {
				fatalError(logger, `CertificateProfile "mark" requires Roots`)
			}
		default:
			fatalError(logger, `CertificateProfile must be "tls", "mark", or empty`,
				"CertificateProfile", lc.CertificateProfile)
		}

		cc := &ctlog.Config{
			Name:             prefix.Host + prefix.Path,
			Key:              k,
			WitnessKey:       wk,
			Cache:            lc.Cache,
			PoolSize:         lc.PoolSize,
			Backend:          b,
			Lock:             db,
			Log:              logger,
			NotAfterStart:    notAfterStart,
			NotAfterLimit:    notAfterLimit,
			MarkCertificates: lc.CertificateProfile == "mark",
			BlockedSPKIs:     blockedSPKIs,
		}

		if time.Now().Format(time.DateOnly) == lc.Inception {
			logger.Info("today is the Inception date, creating log")
			if err := ctlog.CreateLog(ctx, cc); err == ctlog.ErrLogExists {
				logger.Info("log exists")
			} else if err != nil {
				fatalError(logger, "failed to create log", "err", err)
			}
		}

		l, err := ctlog.LoadLog(ctx, cc)
		if errors.Is(err, ctlog.ErrLogNotFound) {
			fatalError(logger, "log not found, but today is not the Inception date",
				"today", time.Now().Format(time.DateOnly), "inception", lc.Inception)
		} else if err != nil {
			fatalError(logger, "failed to load log", "err", err)
		}
		defer l.CloseCache()

		reloadChan := make(chan os.Signal, 1)
		signal.Notify(reloadChan, syscall.SIGHUP)
		if lc.Roots != "" {
			if lc.CCADBRoots != "" || lc.ExtraRoots != "" {
				fatalError(logger, "can't set both Roots and CCADBRoots or ExtraRoots")
			}
			if err := loadRoots(ctx, lc, l); err != nil {
				fatalError(logger, "failed to load Roots", "file", lc.Roots, "err", err)
			}
			serveGroup.Go(func() error {
				for {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-reloadChan:
					}
					if err := loadRoots(ctx, lc, l); err != nil {
						logger.Error("failed to reload Roots on SIGHUP", "file", lc.Roots, "err", err)
						continue
					}
					logger.Info("successfully reloaded roots on SIGHUP", "file", lc.Roots)
				}
			})
		} else {
			switch lc.CCADBRoots {
			case "trusted", "testing", "":
			default:
				fatalError(logger, "CCADBRoots must be 'trusted', 'testing', or empty",
					"CCADBRoots", lc.CCADBRoots)
			}
			serveGroup.Go(func() error {
				if newRoots, err := loadCCADBRoots(ctx, logger, lc, l); err != nil {
					logger.Error("failed to load initial CCADB roots", "err", err)
				} else if newRoots {
					logger.Info("successfully loaded new roots from CCADB/ExtraRoots")
				}
				ticker := time.NewTicker(15 * time.Minute)
				for {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-reloadChan:
					case <-ticker.C:
					}
					if newRoots, err := loadCCADBRoots(ctx, logger, lc, l); err != nil {
						logger.Error("failed to reload CCADB roots", "err", err)
					} else if newRoots {
						logger.Info("successfully loaded new roots from CCADB/ExtraRoots on SIGHUP or timer")
					}
				}
			})
		}

		// Do some consistency checking on the stored log.v3.json file, if any.
		var metadataFinalized bool
		if j, err := b.Fetch(ctx, "log.v3.json"); err == nil {
			var got logInfo
			if err := json.Unmarshal(j, &got); err != nil {
				fatalError(logger, "failed to parse stored log.v3.json", "err", err)
			}
			if got.ShortName != "" && got.ShortName != lc.ShortName {
				fatalError(logger, "stored log.v3.json has mismatching short name",
					"want", lc.ShortName, "got", got.ShortName)
			}
			metadataFinalized = got.FinalTree.RootHash != nil
			if metadataFinalized && l.AcceptingSubmissions() {
				fatalError(logger, "stored log.v3.json shows log is sunsetted, but log is accepting submissions")
			}
		}

		if l.AcceptingSubmissions() {
			if err := updateMetadata(ctx, setLogInfo, lc, cc, nil, false); err != nil {
				fatalError(logger, "failed to update log metadata", "err", err)
			}
			period := 1 * time.Second
			if lc.Period > 0 {
				period = time.Duration(lc.Period) * time.Millisecond
			}
			sequencerGroup.Go(func() error {
				err := l.RunSequencer(sequencerContext, period)
				if e := new(ctlog.SunsetLogError); errors.As(err, e) {
					// Update log.v3.json with the new state and final checkpoint.
					return updateMetadata(sequencerContext, setLogInfo, lc, cc, e, false)
				}
				return err
			})
		} else {
			// Run the sequencer, which will immediately exit and return the
			// final checkpoint. We do this to avoid synchronizing access to the
			// sequencing loop state.
			err := l.RunSequencer(sequencerContext, 10*time.Nanosecond)
			sunsetErr := new(ctlog.SunsetLogError)
			if !errors.As(err, sunsetErr) {
				fatalError(logger, "log not accepting submissions but not sunsetted?", "err", err)
			}
			if err := updateMetadata(sequencerContext, setLogInfo, lc, cc, sunsetErr, metadataFinalized); err != nil {
				fatalError(logger, "failed to update log metadata", "err", err)
			}
			logger.Info("log is not accepting submissions (sunsetted)",
				"tree_size", sunsetErr.FinalTree.N, "timestamp", sunsetErr.FinalTimestamp)
		}
		mux.Handle(prefix.Host+prefix.Path+"/ct/v1/", http.StripPrefix(prefix.Path, l.Handler()))
		mux.Handle(prefix.Host+prefix.Path+"/{$}", homeHandler)

		acmeHosts = append(acmeHosts, prefix.Hostname())

		prometheus.WrapRegistererWith(prometheus.Labels{"log": lc.ShortName}, sunlightMetrics).
			MustRegister(l.Metrics()...)

		mux.HandleFunc(prefix.Host+prefix.Path+"/log.v3.json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			li, _ := logInfoForShortName(lc.ShortName)
			e := json.NewEncoder(w)
			e.SetIndent("", "    ")
			e.Encode(li)
		})
	}

	if c.Witness.Name != "" {
		if len(c.Witnesses) > 0 {
			fatalError(logger, "the deprecated Witness can't be set together with Witnesses")
		}
		logger.Warn("the Witness configuration is deprecated, use Witnesses")
		c.Witnesses = []WitnessConfig{legacyWitnessConfig(c)}
	}

	witnessSigner := signer.NewSoftware(db)
	witnessHosts := make(map[string]bool)
	for _, wc := range c.Witnesses {
		wc.SubmissionPrefix = strings.TrimSuffix(wc.SubmissionPrefix, "/")
		prefix, err := url.Parse(wc.SubmissionPrefix)
		if err != nil {
			fatalError(logger, "failed to parse witness SubmissionPrefix", "err", err)
		}
		if prefix.Scheme != "https" {
			fatalError(logger, "witness SubmissionPrefix must be an https URL",
				"prefix", wc.SubmissionPrefix)
		}
		if prefix.Host == "" {
			fatalError(logger, "witness SubmissionPrefix must have a host",
				"prefix", wc.SubmissionPrefix)
		}
		logger := slog.New(stdlog.Handler.WithAttrs([]slog.Attr{
			slog.String("witness", prefix.Host+prefix.Path),
		}))

		if len(wc.Cosigners) > 1 || len(wc.MirrorCosigners) > 1 {
			fatalError(logger, "only one of Cosigners and one of MirrorCosigners are supported")
		}
		if len(wc.Cosigners) == 0 && len(wc.MirrorCosigners) == 0 {
			fatalError(logger, "neither Cosigners nor MirrorCosigners are set, one must be used")
		}
		if len(wc.MirrorCosigners) == 0 && len(wc.MirrorLogLists) > 0 {
			fatalError(logger, "mirror log lists configured without MirrorCosigners")
		}
		if len(wc.MirrorCosigners) == 0 && wc.MTCCosigners != "" {
			fatalError(logger, "MTC cosigners list configured without MirrorCosigners")
		}

		var b ctlog.Backend
		switch {
		case wc.S3Bucket != "" && wc.LocalDirectory != "":
			fatalError(logger, "only one of S3Bucket or LocalDirectory can be set at the same time")
		case wc.S3Bucket != "":
			b, err = ctlog.NewS3Backend(ctx, wc.S3Region, wc.S3Bucket, wc.S3Endpoint, wc.S3KeyPrefix, logger)
			if err != nil {
				fatalError(logger, "failed to create backend", "err", err)
			}
		case wc.LocalDirectory != "":
			b, err = ctlog.NewLocalBackend(ctx, wc.LocalDirectory, logger)
			if err != nil {
				fatalError(logger, "failed to create backend", "err", err)
			}
		default:
			fatalError(logger, "neither S3Bucket nor LocalDirectory are set, one must be used")
		}

		// Key both the signer view and the witness state by SubmissionPrefix.
		view, err := witnessSigner.View(wc.SubmissionPrefix)
		if err != nil {
			fatalError(logger, "failed to open witness view", "err", err)
		}
		config := &witness.Config{
			ID:      wc.SubmissionPrefix,
			View:    view,
			Backend: b,
			Lock:    db,
			Log:     logger,
		}

		// newKey loads a cosigner key in view, creating its binding row only
		// on the cosigner's Inception date (or for legacy Witness configs).
		newKey := func(name, inception string, key crypto.Signer) signer.Key {
			cs, err := torchwood.NewCosignatureSigner(name, key)
			if err != nil {
				fatalError(logger, "failed to create cosigner", "name", name, "err", err)
			}
			today := time.Now().Format(time.DateOnly)
			k, err := witnessSigner.Key(ctx, view, cs, wc.legacy || today == inception)
			if errors.Is(err, signer.ErrKeyNotFound) {
				fatalError(logger, "cosigner key not found, but today is not the Inception date",
					"name", name, "today", today, "inception", inception)
			} else if err != nil {
				fatalError(logger, "failed to load cosigner key", "name", name, "err", err)
			}
			return k
		}

		for _, cc := range wc.Cosigners {
			seed, err := readSeed(cc.Secret)
			if err != nil {
				fatalError(logger, "failed to load witness seed", "name", cc.Name, "err", err)
			}
			wk, err := deriveEd25519Key(seed, "sunlight Ed25519 witness key", cc.Name)
			if err != nil {
				fatalError(logger, "failed to derive Ed25519 key", "name", cc.Name, "err", err)
			}
			// Sunlight <= v0.12.0 keyed witness state by the cosigner's Ed25519
			// public key, so always derive it to migrate legacy state before
			// creating key bindings—even if Ed25519 signing is disabled.
			if err := witness.MigrateLegacy(ctx, config, witnessSigner, wk.Public().(ed25519.PublicKey)); err != nil {
				fatalError(logger, "failed to migrate the witness state", "name", cc.Name, "err", err)
			}
			if cc.Ed25519 {
				config.WitnessKeys = append(config.WitnessKeys, newKey(cc.Name, cc.Inception, wk))
			}
			mk, err := deriveMLDSA44Key(seed, "sunlight ML-DSA-44 witness key", cc.Name)
			if err != nil {
				fatalError(logger, "failed to derive ML-DSA-44 key", "name", cc.Name, "err", err)
			}
			config.WitnessKeys = append(config.WitnessKeys, newKey(cc.Name, cc.Inception, mk))
		}

		for _, mc := range wc.MirrorCosigners {
			seed, err := readSeed(mc.Secret)
			if err != nil {
				fatalError(logger, "failed to load mirror seed", "name", mc.Name, "err", err)
			}
			mirrorKey, err := deriveMLDSA44Key(seed, "sunlight ML-DSA-44 mirror key", mc.Name)
			if err != nil {
				fatalError(logger, "failed to derive mirror ML-DSA-44 key", "name", mc.Name, "err", err)
			}
			config.MirrorKey = newKey(mc.Name, mc.Inception, mirrorKey)
			if mc.Path == "" || strings.Contains(mc.Path, "/") || mc.Path == "." || mc.Path == ".." {
				fatalError(logger, "mirror cosigner Path must be a single path element",
					"name", mc.Name, "path", mc.Path)
			}
			config.MirrorPath = mc.Path
		}

		w, err := witness.NewWitness(ctx, config)
		if err != nil {
			fatalError(logger, "failed to create witness", "err", err)
		}

		witnessMetrics := prometheus.WrapRegistererWithPrefix("witness_",
			prometheus.WrapRegistererWith(prometheus.Labels{"witness": prefix.Host + prefix.Path}, sunlightMetrics))
		witnessMetrics.MustRegister(w.Metrics()...)

		var mtcCosigners *cosigners.Fetcher
		mtcCosignersChanged := make(chan struct{}, 1)
		if wc.MTCCosigners != "" {
			if wc.MTCRealm != cosigners.PubliclyTrusted && wc.MTCRealm != cosigners.UntrustedValidationOnly {
				fatalError(logger, "MTC realm must be PUBLICLY_TRUSTED or UNTRUSTED_VALIDATION_ONLY",
					"realm", wc.MTCRealm)
			}
			mtcCosigners, err = cosigners.Open(cosigners.Config{Dir: wc.MTCCosigners, Logger: logger})
			if err != nil {
				fatalError(logger, "failed to open the MTC cosigners list", "err", err)
			}
			prometheus.WrapRegistererWithPrefix("mtc_", witnessMetrics).MustRegister(mtcCosigners.Metrics()...)
			sequencerGroup.Go(func() error {
				return mtcCosigners.Run(sequencerContext, func(*cosigners.List) {
					select {
					case mtcCosignersChanged <- struct{}{}:
					default:
					}
				})
			})
		}

		reloadChan := make(chan os.Signal, 1)
		signal.Notify(reloadChan, syscall.SIGHUP)
		sequencerGroup.Go(func() error {
			ticker := time.NewTicker(15 * time.Minute)
			for {
				ctx, cancel := context.WithTimeout(sequencerContext, 5*time.Minute)
				// MTC logs are added first, so that a log that is also in a
				// log list starts at its minimum index.
				if mtcCosigners != nil && mtcCosigners.List() != nil {
					logs := mtcIssuerLogs(mtcCosigners.List(), wc.MTCRealm)
					if err := w.AddLogs(ctx, mtcCosignersURL, logs); err != nil {
						logger.Error("failed to add MTC logs", "err", err)
					}
				}
				for _, url := range wc.LogLists {
					if err := w.PullLogList(ctx, url, false); err != nil {
						logger.Error("failed to pull log list", "list", url, "err", err)
					}
				}
				for _, url := range wc.MirrorLogLists {
					if err := w.PullLogList(ctx, url, true); err != nil {
						logger.Error("failed to pull mirror log list", "list", url, "err", err)
					}
				}
				cancel()
				select {
				case <-sequencerContext.Done():
					return sequencerContext.Err()
				case <-reloadChan:
				case <-mtcCosignersChanged:
				case <-ticker.C:
				}
			}
		})

		mux.Handle(prefix.Host+prefix.Path+"/", http.StripPrefix(prefix.Path, w.Handler()))
		mux.Handle(prefix.Host+prefix.Path+"/{$}", homeHandler)
		if !witnessHosts[prefix.Host] {
			witnessHosts[prefix.Host] = true
			mux.Handle(prefix.Host+"/health", healthHandler)
			mux.Handle(prefix.Host+"/metrics", metricsHandler)
		}

		acmeHosts = append(acmeHosts, prefix.Host)

		info, _ := debug.ReadBuildInfo()
		for _, cc := range wc.Cosigners {
			if wc.MonitoringPrefix == "" {
				fatalError(logger, "missing witness MonitoringPrefix")
			}
			wi := witnessInfo{
				Name:             cc.Name,
				SubmissionPrefix: wc.SubmissionPrefix + "/",
				MonitoringPrefix: strings.TrimSuffix(wc.MonitoringPrefix, "/") + "/",
				LogLists:         wc.LogLists,
			}
			for _, k := range config.WitnessKeys {
				wi.VerifierKeys = append(wi.VerifierKeys, k.Verifier().String())
			}
			if id, ok := strings.CutPrefix(cc.Name, "oid/1.3.6.1.4.1."); ok {
				wi.CosignerID = id
			}
			wi.Software.Name = info.Main.Path
			wi.Software.Version = info.Main.Version
			homeWitnesses = append(homeWitnesses, func() witnessInfo {
				i := wi
				i.Logs, _ = w.Logs()
				return i
			})
			mux.HandleFunc(prefix.Host+prefix.Path+"/witness.v0.json", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				e := json.NewEncoder(w)
				e.SetIndent("", "    ")
				e.Encode(wi)
			})
			if err := uploadWitnessInfo(ctx, b, "witness.v0.json", wi); err != nil {
				fatalError(logger, "failed to upload witness.v0.json", "err", err)
			}
		}
		for _, mc := range wc.MirrorCosigners {
			if mc.MonitoringPrefix == "" {
				fatalError(logger, "missing mirror cosigner MonitoringPrefix", "name", mc.Name)
			}
			pkix, err := x509.MarshalPKIXPublicKey(config.MirrorKey.Verifier().PublicKey())
			if err != nil {
				fatalError(logger, "failed to marshal mirror public key", "err", err)
			}
			mi := witnessInfo{
				Name:             mc.Name,
				SubmissionPrefix: wc.SubmissionPrefix + "/",
				MonitoringPrefix: strings.TrimSuffix(mc.MonitoringPrefix, "/") + "/",
				VerifierKeys:     []string{config.MirrorKey.Verifier().String()},
				LogLists:         wc.MirrorLogLists,
				PublicKeyDER:     pkix,
				PublicKeyBase64:  base64.StdEncoding.EncodeToString(pkix),
			}
			if mtcCosigners != nil {
				mi.LogLists = slices.Concat([]string{mtcCosignersURL}, mi.LogLists)
			}
			if id, ok := strings.CutPrefix(mc.Name, "oid/1.3.6.1.4.1."); ok {
				mi.CosignerID = id
			}
			mi.Software.Name = info.Main.Path
			mi.Software.Version = info.Main.Version
			homeMirrors = append(homeMirrors, func() witnessInfo {
				i := mi
				_, i.Logs = w.Logs()
				return i
			})
			infoPath := config.MirrorPath + "/mirror.v0.json"
			mux.HandleFunc(prefix.Host+prefix.Path+"/"+infoPath, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				e := json.NewEncoder(w)
				e.SetIndent("", "    ")
				e.Encode(mi)
			})
			if err := uploadWitnessInfo(ctx, b, infoPath, mi); err != nil {
				fatalError(logger, "failed to upload mirror.v0.json", "err", err)
			}
		}
	}

	handler := reused.NewHandler(mux)
	handler = heavyhitter.NewHandler(handler)
	handler = clientaddr.NewHandler(c.TrustReverseProxy, handler)
	s := &http.Server{
		Handler:      handler,
		ConnContext:  reused.ConnContext,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 15 * time.Second,
		ErrorLog:     stdlog.HTTPErrorLog,
	}
	if *testCertFlag {
		cert, err := tls.LoadX509KeyPair("sunlight.pem", "sunlight-key.pem")
		if err != nil {
			fatalError(logger, "failed to load test cert", "err", err)
		}
		s.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
		}
	} else if c.ACME.Cache != "" {
		acmeHosts = append(acmeHosts, c.ACME.Hosts...)
		m := &autocert.Manager{
			Cache:      autocert.DirCache(c.ACME.Cache),
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(acmeHosts...),
			Client: &acme.Client{
				DirectoryURL: c.ACME.Directory,
				UserAgent:    "filippo.io/sunlight",
			},
		}
		s.TLSConfig = m.TLSConfig()
	} else {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		s.Protocols = protocols
	}

	if s.TLSConfig != nil {
		s.TLSConfig.KeyLogWriter = keylog.Writer
	}

	if len(c.Listen) == 0 {
		fatalError(logger, "no Listen addresses specified in config")
	}
	for _, addr := range c.Listen {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			fatalError(logger, "failed to listen", "addr", addr, "err", err)
		}
		serveGroup.Go(func() error {
			if s.TLSConfig != nil {
				return s.ServeTLS(l, "", "")
			}
			return s.Serve(l)
		})
	}

	if err := sequencerGroup.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("sequencer error", "err", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Shutdown(shutdownCtx); err != nil {
		logger.Error("Shutdown error", "err", err)
	}

	if err := serveGroup.Wait(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("serve error", "err", err)
	}

	os.Exit(1)
}

var optsJSON = &ctlog.UploadOptions{ContentType: "application/json"}

func updateMetadata(ctx context.Context, setLogInfo func(string, logInfo), lc LogConfig, cc *ctlog.Config, e *ctlog.SunsetLogError, skipUpload bool) error {
	pkix, err := x509.MarshalPKIXPublicKey(&cc.Key.PublicKey)
	if err != nil {
		return err
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})
	logID := sha256.Sum256(pkix)
	rateLimit := lc.PoolSize
	if lc.Period > 0 {
		rateLimit = lc.PoolSize * 1000 / lc.Period
	}
	log := logInfo{
		Name:             cc.Name,
		ShortName:        lc.ShortName,
		ID:               base64.StdEncoding.EncodeToString(logID[:]),
		SubmissionPrefix: lc.SubmissionPrefix + "/",
		MonitoringPrefix: lc.MonitoringPrefix + "/",
		RateLimit:        rateLimit,
		PublicKeyPEM:     string(pemKey),
		PublicKeyDER:     pkix,
		PublicKeyBase64:  base64.StdEncoding.EncodeToString(pkix),
		MMD:              60,
		MMDSeconds:       60,
		TLSOnly:          lc.CertificateProfile != "mark",
		LogSpec:          "static-ct-api",
	}
	log.Interval.NotAfterStart = lc.NotAfterStart
	log.Interval.NotAfterLimit = lc.NotAfterLimit
	log.SubmissionEndpoint.URL = log.SubmissionPrefix
	log.MonitoringEndpoint.URL = log.MonitoringPrefix
	switch {
	case lc.Roots != "":
		// No IntendedUse for custom roots (including all mark certificate logs).
	case lc.CCADBRoots == "trusted" || lc.CCADBRoots == "":
		log.IntendedUse = "production"
	case lc.CCADBRoots == "testing":
		log.IntendedUse = "test"
	}
	readOnlyAt := cc.NotAfterLimit.Add(ctlog.ReadOnlyAfter)
	if e != nil {
		log.Status = "readonly"
		log.StatusTimestamp = readOnlyAt.Format(time.RFC3339)
		log.FinalTree.RootHash = e.FinalTree.Hash[:]
		log.FinalTree.Size = e.FinalTree.N
		log.FinalTree.Timestamp = e.FinalTimestamp
	} else {
		log.Status = "active"
		log.StatusTimestamp = lc.Inception + "T00:00:00Z"
		log.PlannedChanges = []PlannedChange{{
			NewStatus:     "readonly",
			EffectiveDate: readOnlyAt.Format(time.RFC3339),
		}}
	}
	info, _ := debug.ReadBuildInfo()
	log.Software.Name = info.Main.Path
	log.Software.Version = info.Main.Version

	setLogInfo(lc.ShortName, log)

	// The metadata for the final tree has already been written, so there is no
	// point rewriting it, and its data directory may well be read-only.
	if skipUpload {
		return nil
	}

	j, err := json.MarshalIndent(log, "", "    ")
	if err != nil {
		return err
	}
	return cc.Backend.Upload(ctx, "log.v3.json", j, optsJSON)
}

func fetchCheckpoint(ctx context.Context, logger *slog.Logger, prefix string) []byte {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", prefix+"/checkpoint", nil)
	if err != nil {
		fatalError(logger, "failed to create request", "err", err)
	}
	req.Header.Set("User-Agent", "+https://filippo.io/sunlight")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fatalError(logger, "failed to fetch checkpoint from MonitoringPrefix", "err", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fatalError(logger, "failed to fetch checkpoint from MonitoringPrefix", "status", resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		fatalError(logger, "failed to read checkpoint body", "err", err)
	}
	return b
}

// legacyWitnessConfig translates the deprecated [Config.Witness] into a
// WitnessConfig.
func legacyWitnessConfig(c *Config) WitnessConfig {
	wc := WitnessConfig{
		SubmissionPrefix: cmp.Or(c.Witness.SubmissionPrefix, "https://"+c.Witness.Name),
		MonitoringPrefix: c.Witness.MonitoringPrefix,
		Cosigners: []CosignerConfig{{
			Name:    c.Witness.Name,
			Secret:  c.Witness.Secret,
			Ed25519: true,
		}},
		LogLists:       c.Witness.LogLists,
		MirrorLogLists: c.Witness.MirrorLogLists,
		MTCCosigners:   c.Witness.MTCCosigners,
		MTCRealm:       c.Witness.MTCRealm,
		S3Region:       c.Witness.S3Region,
		S3Bucket:       c.Witness.S3Bucket,
		S3Endpoint:     c.Witness.S3Endpoint,
		S3KeyPrefix:    c.Witness.S3KeyPrefix,
		LocalDirectory: c.Witness.LocalDirectory,
		legacy:         true,
	}
	if c.Witness.MirrorName != "" {
		wc.MirrorCosigners = []MirrorCosignerConfig{{
			Name:             c.Witness.MirrorName,
			Secret:           c.Witness.Secret,
			MonitoringPrefix: strings.TrimSuffix(c.Witness.MonitoringPrefix, "/") + "/mirror/",
			Path:             "mirror",
		}}
	}
	return wc
}

// readSeed loads a 32-byte cosigner secret seed from path.
func readSeed(path string) ([]byte, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(seed) != 32 {
		return nil, errors.New("seed file must be exactly 32 bytes")
	}
	return seed, nil
}

// deriveEd25519Key derives a cosigner's Ed25519 key from seed using HKDF.
func deriveEd25519Key(seed []byte, label, name string) (ed25519.PrivateKey, error) {
	secret := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, seed, []byte(label), []byte(name)), secret); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(secret), nil
}

// deriveMLDSA44Key derives a cosigner's ML-DSA-44 key from seed using HKDF.
func deriveMLDSA44Key(seed []byte, label, name string) (*mldsa.PrivateKey, error) {
	secret := make([]byte, mldsa.PrivateKeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, seed, []byte(label), []byte(name)), secret); err != nil {
		return nil, err
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA44(), secret)
}

// uploadWitnessInfo uploads witness.v0.json or mirror.v0.json, failing if an
// existing file has a different cosigner name.
func uploadWitnessInfo(ctx context.Context, b ctlog.Backend, key string, info witnessInfo) error {
	if j, err := b.Fetch(ctx, key); err == nil {
		var got witnessInfo
		if err := json.Unmarshal(j, &got); err != nil {
			return fmt.Errorf("failed to parse stored file: %w", err)
		}
		if got.Name != info.Name {
			return fmt.Errorf("stored file has mismatching name %q, want %q", got.Name, info.Name)
		}
	}
	j, err := json.MarshalIndent(info, "", "    ")
	if err != nil {
		return err
	}
	return b.Upload(ctx, key, j, optsJSON)
}

func fatalError(logger *slog.Logger, msg string, args ...any) {
	logger.Error(msg, args...)
	os.Exit(1)
}
