// Command skylight runs a Certificate Transparency log and
// c2sp.org/tlog-witness / c2sp.org/tlog-mirror read-path server.
//
// A YAML config file is required (specified with -c, by default skylight.yaml),
// the keys are documented in the [Config] type.
//
// If the command line flag -testcert is passed, ACME will be disabled and the
// certificate will be loaded from skylight.pem and skylight-key.pem.
//
// Requests from clients that don't specify an email address in their User-Agent
// will be globally rate-limited to 75 requests per second.
//
// Metrics are exposed publicly at /metrics, and logs are written to stderr in
// human-readable format, and to stdout in JSON format. /health reports the
// health of all logs, returning 500 if any non-staging log is stale; it also
// verifies each witness's served checkpoints against witness.v0.json, and each
// mirror cosigner's checkpoints and right-edge tiles against its mirror.v0.json.
//
// A private HTTP debug server is also started on a random port on localhost. It
// serves the net/http/pprof endpoints, the [heavyhitter] endpoints, the
// [keylog] endpoints, and the [stdlog] endpoints.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/url"
	"os"
	"os/signal"
	"path"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"filippo.io/mlockexe"
	"filippo.io/sunlight"
	"filippo.io/sunlight/internal/clientaddr"
	"filippo.io/sunlight/internal/heavyhitter"
	"filippo.io/sunlight/internal/hyperloglog"
	"filippo.io/sunlight/internal/keylog"
	"filippo.io/sunlight/internal/reused"
	"filippo.io/sunlight/internal/stdlog"
	"filippo.io/sunlight/internal/witness"
	"filippo.io/torchwood"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/sync/errgroup"
	"gopkg.in/yaml.v3"
)

type Config struct {
	// Listen are the addresses to listen on, e.g. ":443".
	Listen []string

	// TrustReverseProxy takes the client address from the X-Forwarded-For
	// header, as set by a reverse proxy, for rate limiting and metrics.
	// Optional. Every request must then go through the proxy, or clients could
	// choose their own address. Using a reverse proxy is not recommended.
	TrustReverseProxy bool

	// ACME configures how Skylight automatically obtains certificates for its HTTPS
	// endpoints. Optional. If missing, Skylight will listen for plain HTTP or h2c.
	ACME struct {
		// Cache is the path to the directory where keys and certificates will
		// be stored. It will be created if it doesn't already exist.
		Cache string

		// Hosts are extra names for which Skylight will obtain a certificate,
		// beyond those configured as part of the MonitoringPrefix of logs and
		// witnesses. Optional.
		Hosts []string

		// Directory is an ACME directory URL to request a certificate from.
		// Defaults to Let's Encrypt Production. Optional.
		Directory string
	}

	// HomeRedirect is the 302 destination of the root. Optional.
	HomeRedirect string

	// LogsJSONPrefix is the full URL prefix of the /logs.json endpoint.
	// Optional. If empty, /logs.json will be served at the root of all hosts.
	// If ACME is enabled, Skylight will obtain a certificate for the host of
	// this URL.
	LogsJSONPrefix string

	// OperatorName is the human-readable name of the CT log operator,
	// served at /logs.json per the operator-list-v1 schema. Optional.
	OperatorName string

	Witnesses []WitnessConfig

	Logs []LogConfig
}

type WitnessConfig struct {
	// MonitoringPrefix is the full URL of the witness's c2sp.org/tlog-witness
	// monitoring prefix. Optional for mirror-only witnesses.
	//
	// The HTTP server will serve the witness at this URL, and if ACME is
	// enabled, Skylight will obtain a certificate for the host of this URL.
	MonitoringPrefix string

	// MirrorCosigners configures the witness's c2sp.org/tlog-mirror cosigners.
	//
	// When empty and MonitoringPrefix is set, Skylight falls back to the
	// Sunlight v0.12.0 layout: if LocalDirectory contains a "mirror"
	// subdirectory, it is served at "{MonitoringPrefix}/mirror/".
	MirrorCosigners []MirrorCosignerConfig

	// LocalDirectory is the path to a local directory where the witness stores
	// its data.
	LocalDirectory string

	// Staging indicates that this witness should not make /health fail.
	Staging bool
}

type MirrorCosignerConfig struct {
	// MonitoringPrefix is the full URL of this cosigner's c2sp.org/tlog-mirror
	// monitoring prefix.
	//
	// The HTTP server serves the mirror at this URL, and if ACME is enabled,
	// Skylight obtains a certificate for its host.
	MonitoringPrefix string

	// Path is the subdirectory of LocalDirectory holding this cosigner's
	// checkpoints and mirror.v0.json, matching MirrorCosignerConfig.Path in
	// Sunlight. Required; must be a single path element.
	//
	// Tiles are always served from the shared "mirror" subdirectory.
	Path string
}

type LogConfig struct {
	// ShortName is the short name for the log, used as a metrics and logs label.
	ShortName string

	// MonitoringPrefix is the full URL of the c2sp.org/static-ct-api monitoring
	// prefix of the log.
	//
	// The HTTP server will serve the log at this URL, and if ACME is enabled,
	// Skylight will obtain a certificate for the host of this URL.
	MonitoringPrefix string

	// LocalDirectory is the path to a local directory where the log will store
	// its data. It must be dedicated to this specific log instance.
	LocalDirectory string

	// Staging indicates that this log should not make /health fail.
	Staging bool
}

// TAT is the Theoretical Arrival Time of a Generic Cell Rate Algorithm (GCRA)
// rate limit. See https://letsencrypt.org/2025/01/30/scaling-rate-limits/.
type TAT struct {
	sync.Mutex
	time.Time
}

// Allow returns whether the request is allowed. If it is allowed, it updates
// the TAT. Otherwise, it returns the time at which the request can be retried.
func (t *TAT) Allow(interval time.Duration, burst int) (allow bool, retryAfter time.Time) {
	now := time.Now()
	t.Lock()
	defer t.Unlock()
	tat := t.Time
	if tat.Before(now) {
		t.Time = now.Add(interval)
		return true, time.Time{}
	}
	nowPlusBurst := now.Add(interval * time.Duration(burst))
	if tat.Before(nowPlusBurst) {
		t.Time = tat.Add(interval)
		return true, time.Time{}
	}
	return false, now.Add(tat.Sub(nowPlusBurst))
}

// Reserve claims the next slot and returns how long to wait before using it.
// If the wait would exceed maxWait, it returns false without claiming a slot.
func (t *TAT) Reserve(interval time.Duration, burst int, maxWait time.Duration) (wait time.Duration, ok bool) {
	now := time.Now()
	t.Lock()
	defer t.Unlock()
	tat := t.Time
	if tat.Before(now) {
		tat = now
	}
	wait = tat.Sub(now) - interval*time.Duration(burst)
	if wait > maxWait {
		return 0, false
	}
	t.Time = tat.Add(interval)
	return max(wait, 0), true
}

// rateLimitInterval allows 75 req/s, which at the average size of a full data
// tile works out to about 100Mbps.
const rateLimitInterval = 1 * time.Second / 75
const rateLimitBurst = 10

// anonymousClientLimit rate-limits CT log clients that don't include an email
// address in their User-Agent.
var anonymousClientLimit TAT

// anonymousMirrorClientLimit is like anonymousClientLimit, for witness and
// mirror endpoints. Keeping it separate prevents noisy anonymous CT log
// scrapers from starving mirror clients.
var anonymousMirrorClientLimit TAT

// legacyCertstreamPartialLimit is the rate-limit for partial tile fetches by
// older versions of Certstream Server Go.
//
// These clients lack a dampening mechanism to avoid over-fetching partials and
// have an off-by-one bug that causes them to refetch the partial every second
// if the log didn't grow, or refetch the full tile if the next partial fetch
// gets a 429. See https://github.com/d-Rickyy-b/certstream-server-go/issues/104.
//
// Rather than rejecting requests over the limit, hold them: a rejected partial
// leaves these clients with an index at the end of the previous full tile,
// which they then refetch on every poll, so rejecting costs more than serving.
//
// Their poll loop is sequential, so holding the partial slows down the whole
// loop and the served rate settles at the limit.
var legacyCertstreamPartialLimit TAT

// legacyCertstreamMaxWait is how long we'll hold Certstream partial fetches.
// These clients have a timeout of 30s, after which they would behave as if they
// got a 429.
//
// It bounds the number of held requests to rate limit × maximum wait.
//
// At 75 req/s this accommodates 1875 client-log pairs, e.g. 375 clients
// following five logs on this host.
const legacyCertstreamMaxWait = 25 * time.Second

func newRateLimitHandler(ctx context.Context, anonymousLimit *TAT, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if clientFromContext(r.Context()) == "anonymous" {
			msg := "Please add an email address to your User-Agent."
			w.Header().Add("Skylight-Rate-Limited", msg)
			allow, retryAfter := anonymousLimit.Allow(rateLimitInterval, rateLimitBurst)
			if !allow {
				w.Header().Set("Retry-After", retryAfter.Format(time.RFC1123))
				// The content headers set optimistically before dispatch don't
				// apply to the error body. The file server drops them from its
				// own error responses (see serveError in net/http/fs.go), but
				// http.Error doesn't, so drop them here.
				w.Header().Del("Content-Encoding")
				w.Header().Del("Cache-Control")
				http.Error(w, msg, http.StatusTooManyRequests)
				return
			}
		}
		if familyFromContext(r.Context()) == "certstream-go-legacy" &&
			kindFromContext(r.Context()) == "partial" {
			msg := "Please update your certstream-server-go version."
			w.Header().Add("Skylight-Rate-Limited", msg)
			wait, ok := legacyCertstreamPartialLimit.Reserve(rateLimitInterval, rateLimitBurst, legacyCertstreamMaxWait)
			// If the wait would exceed the maximum, we have a difficult choice:
			// rejecting the request would cause the client to refetch the full
			// tile, and holding for longer would work like a rejection. Just
			// serve it instead. If this happens often, we should raise the rate.
			if ok && wait > 0 {
				http.NewResponseController(w).SetWriteDeadline(time.Now().Add(wait + 15*time.Second))
				timer := time.NewTimer(wait)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-r.Context().Done():
					return
				case <-ctx.Done():
					// Don't block shutdown.
				}
			}
		}
		handler.ServeHTTP(w, r)
	})
}

type kindContextKey struct{}

func kindFromContext(ctx context.Context) string {
	k, _ := ctx.Value(kindContextKey{}).(string)
	return k
}

type originContextKey struct{}

func originFromContext(ctx context.Context) string {
	k, _ := ctx.Value(originContextKey{}).(string)
	return k
}

type clientContextKey struct{}

func clientFromContext(ctx context.Context) string {
	c, _ := ctx.Value(clientContextKey{}).(string)
	return c
}

type familyContextKey struct{}

func familyFromContext(ctx context.Context) string {
	c, _ := ctx.Value(familyContextKey{}).(string)
	return c
}

type rateLimitedHandlerContextKey struct{}

func rateLimitedHandlerFromContext(ctx context.Context) http.Handler {
	h, _ := ctx.Value(rateLimitedHandlerContextKey{}).(http.Handler)
	return h
}

type unlimitedHandlerContextKey struct{}

func unlimitedHandlerFromContext(ctx context.Context) http.Handler {
	h, _ := ctx.Value(unlimitedHandlerContextKey{}).(http.Handler)
	return h
}

// filePrefixContextKey carries the on-disk path prefix ("/{origin}" or
// "/{dir}/{origin}") restored by the witness file handler after logMux routing.
type filePrefixContextKey struct{}

func filePrefixFromContext(ctx context.Context) string {
	p, _ := ctx.Value(filePrefixContextKey{}).(string)
	return p
}

var clientFamilies = []struct {
	Label  string
	Prefix string
}{
	{"certstream-go", "Certstream Server"},
	{"certstream-rust", "certstream-server-rust/"},
	{"certspotter", "certspotter/"},
	{"gungnir", "gungnir +https://github.com/g0ldencybersec/gungnir"},
	{"gungnir-rix4uni", "gungnir +https://github.com/rix4uni/gungnir"},
	{"linkdata-certstream", "certstream (+https://github.com/linkdata/certstream)"},
	{"crlite", "ct-fetch; +https://github.com/mozilla/crlite"},
	{"crtsh", "github.com/crtsh/"},
	{"google-ct-bot", "Google-CT-bot"},

	{"go-http-client-1.1", "Go-http-client/1.1"},
	{"go-http-client-2.0", "Go-http-client/2.0"},
	{"python-httpx", "python-httpx/"},
	{"python-requests", "python-requests/"},
	{"python", "Python/"},
	{"curl", "curl/"},
	{"restsharp", "RestSharp/"},
	{"req", "req/"},
	{"node", "node"},
	{"undici", "undici"},
	{"axios", "axios/"},
	{"node-fetch", "node-fetch"},
	{"ruby", "Ruby"},
	{"browser", "Mozilla/5.0"},

	{"hetrixtools", "HetrixTools Uptime Monitoring Bot"},
	{"prometheus", "Prometheus/"},
}

// clientAddresses tracks the client IP addresses observed per family, to
// estimate how many distinct ones there were in the last five minutes.
var clientAddresses = &clientWindows{windows: make(map[string]*hyperloglog.Window)}

type clientWindows struct {
	mu      sync.Mutex
	windows map[string]*hyperloglog.Window
}

func (c *clientWindows) Add(family, addr string) {
	c.mu.Lock()
	w, ok := c.windows[family]
	if !ok {
		w = hyperloglog.NewWindow(5, time.Minute)
		c.windows[family] = w
	}
	c.mu.Unlock()
	w.Add(addr)
}

// Estimates returns the estimated number of distinct addresses per family.
func (c *clientWindows) Estimates() map[string]float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := make(map[string]float64, len(c.windows))
	for family, w := range c.windows {
		e[family], _ = w.Estimate()
	}
	return e
}

// clientPaths tracks the (client, path) pairs requested in the last five
// minutes. Except for checkpoints, these should match the request count,
// otherwise some clients are re-fetching duplicate entries.
var clientPaths = &pathWindows{windows: make(map[pathKey]*hyperloglog.Window)}

type pathKey struct{ log, kind, family string }

type pathWindows struct {
	mu      sync.Mutex
	windows map[pathKey]*hyperloglog.Window
}

func (p *pathWindows) Add(log, kind, family, client, path string) {
	k := pathKey{log, kind, family}
	p.mu.Lock()
	w, ok := p.windows[k]
	if !ok {
		w = hyperloglog.NewWindow(5, time.Minute)
		p.windows[k] = w
	}
	p.mu.Unlock()
	w.Add(client + " " + path)
}

type pathStats struct {
	distinct float64 // estimated distinct (client, path) pairs
	total    int     // total requests over the same span
}

// Estimates returns the estimated number of distinct (client, path) pairs,
// along with the number of requests over the same span.
func (p *pathWindows) Estimates() map[pathKey]pathStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := make(map[pathKey]pathStats, len(p.windows))
	for k, w := range p.windows {
		d, n := w.Estimate()
		e[k] = pathStats{d, n}
	}
	return e
}

// newClientPathsHandler records the client and path of each request in
// clientPaths, under the log name returned by logName.
func newClientPathsHandler(logName func(context.Context) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		clientPaths.Add(logName(ctx), kindFromContext(ctx), familyFromContext(ctx), clientaddr.Source(r).String(), r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

func newClientContextHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgent := r.UserAgent()

		// If you are reading this to figure out how to bypass the rate limit,
		// we know it's easy, but please don't. We also know how to make your
		// life harder by blocking your ASN or fingerprinting your client.
		//
		// There's no need to bypass anything!
		//
		// We don't need to know who you are, we only want to be able to contact
		// you if necessary: you can just register a throwaway email address,
		// forward it to your email, and put that in your User-Agent.
		//
		// Thank you!
		if strings.Contains(userAgent, "example.com") {
			r = r.WithContext(context.WithValue(r.Context(), clientContextKey{}, "anonymous"))
		} else if strings.Contains(userAgent, "@") {
			r = r.WithContext(context.WithValue(r.Context(), clientContextKey{}, "with-email"))
		} else if strings.Contains(userAgent, "https://") {
			r = r.WithContext(context.WithValue(r.Context(), clientContextKey{}, "with-url"))
		} else if strings.Contains(userAgent, "github.com/") {
			r = r.WithContext(context.WithValue(r.Context(), clientContextKey{}, "with-github"))
		} else {
			r = r.WithContext(context.WithValue(r.Context(), clientContextKey{}, "anonymous"))
		}

		family := "other"
		if userAgent == "" {
			family = "empty"
		} else {
			for _, cf := range clientFamilies {
				if strings.HasPrefix(userAgent, cf.Prefix) {
					family = cf.Label
				}
			}
		}
		if family == "other" && strings.Contains(userAgent, " sunlight/v") {
			family = "sunlight"
		}
		if family == "certstream-go" {
			v := strings.TrimPrefix(userAgent, "Certstream Server ")
			v, _, _ = strings.Cut(v, " ")
			v = "v" + strings.TrimLeft(v, "v") // some clients send vv1.9.0
			if semver.IsValid(v) && semver.Compare(v, "v1.10.0-beta.1") < 0 {
				family = "certstream-go-legacy"
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), familyContextKey{}, family))

		clientAddresses.Add(family, clientaddr.Source(r).String())

		next.ServeHTTP(w, r)
	})
}

func main() {
	fs := flag.NewFlagSet("skylight", flag.ExitOnError)
	configFlag := fs.String("c", "skylight.yaml", "path to the config file")
	testCertFlag := fs.Bool("testcert", false, "use skylight.pem and skylight-key.pem instead of ACME")
	fs.Parse(os.Args[1:])

	logger := slog.New(stdlog.Handler)

	if locked, err := mlockexe.OnFault(); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		logger.Warn("failed to lock executable in memory", "locked", locked, "err", err)
	} else if err == nil {
		logger.Info("locked executable in memory", "bytes", locked)
	}

	yml, err := os.ReadFile(*configFlag)
	if err != nil {
		fatalError(logger, "failed to read config file", "err", err)
	}
	c := &Config{}
	if err := yaml.Unmarshal(yml, c); err != nil {
		fatalError(logger, "failed to parse config file", "err", err)
	}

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

	mux := http.NewServeMux()

	metrics := prometheus.NewRegistry()
	metrics.MustRegister(collectors.NewGoCollector())
	metrics.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reqInFlight := prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "http_in_flight_requests",
			Help: "Requests currently being served.",
		},
	)
	reqCount := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "HTTP requests served.",
		},
		[]string{"log", "kind", "client", "family", "reused", "code"},
	)
	reqDuration := prometheus.NewSummaryVec(
		prometheus.SummaryOpts{
			Name:       "http_request_duration_seconds",
			Help:       "HTTP request serving latencies in seconds, at the file handler.",
			Objectives: map[float64]float64{0.5: 0.05, 0.75: 0.025, 0.9: 0.01, 0.99: 0.001},
			MaxAge:     1 * time.Minute,
			AgeBuckets: 6,
		},
		[]string{"log", "kind"},
	)
	resSize := prometheus.NewSummaryVec(
		prometheus.SummaryOpts{
			Name:       "http_response_size_bytes",
			Help:       "HTTP response sizes in bytes for file, at the file handler.",
			Objectives: map[float64]float64{0.5: 0.05, 0.75: 0.025, 0.9: 0.01, 0.99: 0.001},
			MaxAge:     1 * time.Minute,
			AgeBuckets: 6,
		},
		[]string{"log", "kind", "family"},
	)
	distinctClients := prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "distinct_clients",
			Help: "Estimated number of distinct client IP addresses in the last five minutes.",
		},
		[]string{"family"},
	)
	clientPathsDistinct := prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "client_paths_distinct",
			Help: "Estimated number of distinct (client IP address, path) pairs requested in the last five minutes.",
		},
		[]string{"log", "kind", "family"},
	)
	clientPathsRequests := prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "client_paths_requests",
			Help: "Total number of requests over the same span as client_paths_distinct.",
		},
		[]string{"log", "kind", "family"},
	)
	skylightMetrics := prometheus.WrapRegistererWithPrefix("skylight_", metrics)
	skylightMetrics.MustRegister(reqInFlight, reqCount, reqDuration, resSize, distinctClients, clientPathsDistinct, clientPathsRequests)

	metricsHandler := promhttp.InstrumentMetricHandler(metrics,
		promhttp.HandlerFor(metrics, promhttp.HandlerOpts{
			ErrorLog: slog.NewLogLogger(stdlog.Handler.WithAttrs(
				[]slog.Attr{slog.String("source", "metrics")},
			), slog.LevelWarn),
			Registry: metrics,
		}))
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		for family, n := range clientAddresses.Estimates() {
			distinctClients.WithLabelValues(family).Set(n)
		}
		for k, s := range clientPaths.Estimates() {
			clientPathsDistinct.WithLabelValues(k.log, k.kind, k.family).Set(s.distinct)
			clientPathsRequests.WithLabelValues(k.log, k.kind, k.family).Set(float64(s.total))
		}
		metricsHandler.ServeHTTP(w, r)
	})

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
	skylightMetrics.MustRegister(buildInfoGauge)

	homeRedirect := http.RedirectHandler(c.HomeRedirect, http.StatusFound)
	homeRedirect = promhttp.InstrumentHandlerCounter(reqCount.MustCurryWith(
		prometheus.Labels{"log": "", "kind": "index"}), homeRedirect,
		promhttp.WithLabelFromCtx("reused", reused.LabelFromContext),
		promhttp.WithLabelFromCtx("client", clientFromContext),
		promhttp.WithLabelFromCtx("family", familyFromContext))
	if c.HomeRedirect != "" {
		mux.Handle("/{$}", homeRedirect)
	}

	// logMux is a Handler that serves a tlog-tiles log at root, using the
	// rate-limited and unlimited handlers in the request Context, specializing
	// the request, setting headers and context keys.
	logMux := http.NewServeMux()
	if c.HomeRedirect != "" {
		logMux.Handle("/{$}", homeRedirect)
	}
	logMux.HandleFunc("GET /checkpoint", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "checkpoint"))
		unlimitedHandlerFromContext(r.Context()).ServeHTTP(w, r)
	})
	logMux.HandleFunc("GET /log.v3.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "log.v3.json"))
		unlimitedHandlerFromContext(r.Context()).ServeHTTP(w, r)
	})
	logMux.HandleFunc("GET /issuer/{issuer}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
		r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "issuer"))
		rateLimitedHandlerFromContext(r.Context()).ServeHTTP(w, r)
	})
	logMux.HandleFunc("GET /tile/{tile...}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
		tilePath := "tile/" + r.PathValue("tile")
		tile, err := sunlight.ParseTilePath(tilePath)
		if err != nil {
			tile, err = torchwood.ParseTilePath(tilePath)
		}
		_ = err // an invalid tile will take the default case below
		switch tile.L {
		case -1:
			w.Header().Set("Content-Encoding", "gzip")
			if tile.W < sunlight.TileWidth {
				r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "partial"))
			} else {
				r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "data"))
			}
		case -2:
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/jsonl; charset=utf-8")
			r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "names"))
		default:
			r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "tile"))
		}
		rateLimitedHandlerFromContext(r.Context()).ServeHTTP(w, r)
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var acmeHosts []string
	roots := make(map[LogConfig]*os.Root)
	for _, lc := range c.Logs {
		if lc.ShortName == "" {
			fatalError(logger, "missing short name for log")
		}
		logger := slog.New(stdlog.Handler.WithAttrs([]slog.Attr{
			slog.String("log", lc.ShortName),
		}))

		prefix, err := parsePrefix(lc.MonitoringPrefix)
		if err != nil {
			fatalError(logger, "invalid MonitoringPrefix", "err", err)
		}

		acmeHosts = append(acmeHosts, prefix.Hostname())

		root, err := os.OpenRoot(lc.LocalDirectory)
		if err != nil {
			fatalError(logger, "failed to open local directory", "err", err)
		}
		roots[lc] = root
		handler := http.FileServerFS(filesOnlyFS{root.FS()})

		// Wrap the file handler with duration and response size metrics.
		// Avoid tracking the size and duration of errors or simple responses.
		labels := prometheus.Labels{"log": lc.ShortName}
		handler = promhttp.InstrumentHandlerDuration(reqDuration.MustCurryWith(labels), handler,
			promhttp.WithLabelFromCtx("kind", kindFromContext))
		handler = promhttp.InstrumentHandlerResponseSize(resSize.MustCurryWith(labels), handler,
			promhttp.WithLabelFromCtx("kind", kindFromContext),
			promhttp.WithLabelFromCtx("family", familyFromContext))
		handler = newClientPathsHandler(func(context.Context) string { return lc.ShortName }, handler)

		// Then, apply the rate limit handler. Keep an unrestricted handler for
		// small browser-friendly endpoints like checkpoint and JSON metadata.
		rateLimitedHandler := newRateLimitHandler(ctx, &anonymousClientLimit, handler)
		unlimitedHandler := handler

		// Next, the request counter. It needs to go before the mux as it uses
		// the context keys we set in the per-path handlers, but after the rate
		// limit handler, so it will capture the 429 errors.
		unlimitedHandler = promhttp.InstrumentHandlerCounter(reqCount.MustCurryWith(labels), unlimitedHandler,
			promhttp.WithLabelFromCtx("kind", kindFromContext),
			promhttp.WithLabelFromCtx("reused", reused.LabelFromContext),
			promhttp.WithLabelFromCtx("client", clientFromContext),
			promhttp.WithLabelFromCtx("family", familyFromContext))
		rateLimitedHandler = promhttp.InstrumentHandlerCounter(reqCount.MustCurryWith(labels), rateLimitedHandler,
			promhttp.WithLabelFromCtx("kind", kindFromContext),
			promhttp.WithLabelFromCtx("reused", reused.LabelFromContext),
			promhttp.WithLabelFromCtx("client", clientFromContext),
			promhttp.WithLabelFromCtx("family", familyFromContext))

		patternPrefix := "GET " + prefix.Host + prefix.Path
		logMux := http.StripPrefix(prefix.Path, logMux)
		mux.HandleFunc(patternPrefix+"/", func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(context.WithValue(r.Context(), rateLimitedHandlerContextKey{}, rateLimitedHandler))
			r = r.WithContext(context.WithValue(r.Context(), unlimitedHandlerContextKey{}, unlimitedHandler))
			logMux.ServeHTTP(w, r)
		})
	}

	var witnessChecks []witnessHealth
	for _, wc := range c.Witnesses {
		logger := slog.New(stdlog.Handler.WithAttrs([]slog.Attr{
			slog.String("witness", cmp.Or(wc.MonitoringPrefix, wc.LocalDirectory)),
		}))
		if wc.MonitoringPrefix == "" && len(wc.MirrorCosigners) == 0 {
			fatalError(logger, "neither MonitoringPrefix nor MirrorCosigners are set, one must be used")
		}

		root, err := os.OpenRoot(wc.LocalDirectory)
		if err != nil {
			fatalError(logger, "failed to open witness directory", "err", err)
		}
		handler := http.FileServerFS(filesOnlyFS{root.FS()})

		handler = func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := filePrefixFromContext(r.Context()) + r.URL.Path

				r2 := new(http.Request)
				*r2 = *r
				r2.URL = new(url.URL)
				*r2.URL = *r.URL
				r2.URL.Path = p
				r2.URL.RawPath = ""

				h.ServeHTTP(w, r2)
			})
		}(handler)

		handler = promhttp.InstrumentHandlerDuration(reqDuration, handler,
			promhttp.WithLabelFromCtx("log", originFromContext),
			promhttp.WithLabelFromCtx("kind", kindFromContext))
		handler = promhttp.InstrumentHandlerResponseSize(resSize, handler,
			promhttp.WithLabelFromCtx("log", originFromContext),
			promhttp.WithLabelFromCtx("kind", kindFromContext),
			promhttp.WithLabelFromCtx("family", familyFromContext))
		handler = newClientPathsHandler(originFromContext, handler)

		unlimitedHandler := promhttp.InstrumentHandlerCounter(reqCount, handler,
			promhttp.WithLabelFromCtx("log", originFromContext),
			promhttp.WithLabelFromCtx("kind", kindFromContext),
			promhttp.WithLabelFromCtx("reused", reused.LabelFromContext),
			promhttp.WithLabelFromCtx("client", clientFromContext),
			promhttp.WithLabelFromCtx("family", familyFromContext))
		rateLimitedHandler := promhttp.InstrumentHandlerCounter(reqCount,
			newRateLimitHandler(ctx, &anonymousMirrorClientLimit, handler),
			promhttp.WithLabelFromCtx("log", originFromContext),
			promhttp.WithLabelFromCtx("kind", kindFromContext),
			promhttp.WithLabelFromCtx("reused", reused.LabelFromContext),
			promhttp.WithLabelFromCtx("client", clientFromContext),
			promhttp.WithLabelFromCtx("family", familyFromContext))

		// Cap the cardinality of the origin metric label by only recording ones
		// that exist on the filesystem.
		cappedOrigin := func(origin, prefix string) string {
			if _, err := root.Stat(prefix + origin + "/checkpoint"); err != nil {
				return ""
			}
			return origin
		}

		if wc.MonitoringPrefix != "" {
			prefix, err := parsePrefix(wc.MonitoringPrefix)
			if err != nil {
				fatalError(logger, "invalid witness MonitoringPrefix", "err", err)
			}
			acmeHosts = append(acmeHosts, prefix.Hostname())

			patternPrefix := "GET " + prefix.Host + prefix.Path
			if c.HomeRedirect != "" {
				mux.Handle(patternPrefix+"/{$}", homeRedirect)
			}
			mux.HandleFunc(patternPrefix+"/{origin}/", func(w http.ResponseWriter, r *http.Request) {
				origin := r.PathValue("origin")
				r = r.WithContext(context.WithValue(r.Context(), originContextKey{}, cappedOrigin(origin, "")))
				r = r.WithContext(context.WithValue(r.Context(), filePrefixContextKey{}, "/"+origin))
				r = r.WithContext(context.WithValue(r.Context(), rateLimitedHandlerContextKey{}, rateLimitedHandler))
				r = r.WithContext(context.WithValue(r.Context(), unlimitedHandlerContextKey{}, unlimitedHandler))
				// We need to strip the origin from the path because logMux anchors
				// at root. It will be put back before the FileServer Handler.
				http.StripPrefix(prefix.Path+"/"+origin, logMux).ServeHTTP(w, r)
			})
			mux.HandleFunc(patternPrefix+"/witness.v0.json", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Access-Control-Allow-Origin", "*")
				w.Header().Set("Content-Type", "application/json")
				r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "witness.v0.json"))
				http.StripPrefix(prefix.Path, unlimitedHandler).ServeHTTP(w, r)
			})

			witnessChecks = append(witnessChecks, witnessHealth{
				root:    root,
				staging: wc.Staging,
			})
		}

		mirrorCosigners := wc.MirrorCosigners
		checkMirrors := true
		if len(mirrorCosigners) == 0 {
			mirrorCosigners = []MirrorCosignerConfig{{
				MonitoringPrefix: strings.TrimSuffix(wc.MonitoringPrefix, "/") + "/mirror",
				Path:             "mirror",
			}}
			// A legacy v0.12.0 witness might not have mirroring enabled, so
			// only health-check the mirror if the "mirror" directory exists.
			if _, err := root.Stat("mirror"); errors.Is(err, os.ErrNotExist) {
				checkMirrors = false
			} else if err != nil {
				fatalError(logger, "failed to open witness mirror directory", "err", err)
			}
		}
		for _, mc := range mirrorCosigners {
			prefix, err := parsePrefix(mc.MonitoringPrefix)
			if err != nil {
				fatalError(logger, "invalid mirror cosigner MonitoringPrefix", "err", err)
			}
			acmeHosts = append(acmeHosts, prefix.Hostname())
			mirrorPath := mc.Path
			if mirrorPath == "" || strings.Contains(mirrorPath, "/") || mirrorPath == "." || mirrorPath == ".." {
				fatalError(logger, "mirror cosigner Path must be a single path element", "path", mc.Path)
			}

			patternPrefix := "GET " + prefix.Host + prefix.Path
			if c.HomeRedirect != "" {
				mux.Handle(patternPrefix+"/{$}", homeRedirect)
			}
			mux.HandleFunc(patternPrefix+"/{origin}/", func(w http.ResponseWriter, r *http.Request) {
				origin := r.PathValue("origin")
				// Checkpoints are per-cosigner; tiles are shared under "mirror".
				dir := "mirror"
				if r.URL.Path == prefix.Path+"/"+origin+"/checkpoint" {
					dir = mirrorPath
				}
				r = r.WithContext(context.WithValue(r.Context(), originContextKey{}, cappedOrigin(origin, mirrorPath+"/")))
				r = r.WithContext(context.WithValue(r.Context(), filePrefixContextKey{}, "/"+dir+"/"+origin))
				r = r.WithContext(context.WithValue(r.Context(), rateLimitedHandlerContextKey{}, rateLimitedHandler))
				r = r.WithContext(context.WithValue(r.Context(), unlimitedHandlerContextKey{}, unlimitedHandler))
				http.StripPrefix(prefix.Path+"/"+origin, logMux).ServeHTTP(w, r)
			})
			mux.HandleFunc(patternPrefix+"/mirror.v0.json", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Access-Control-Allow-Origin", "*")
				w.Header().Set("Content-Type", "application/json")
				r = r.WithContext(context.WithValue(r.Context(), kindContextKey{}, "mirror.v0.json"))
				r = r.WithContext(context.WithValue(r.Context(), filePrefixContextKey{}, "/"+mirrorPath))
				http.StripPrefix(prefix.Path, unlimitedHandler).ServeHTTP(w, r)
			})

			if checkMirrors {
				witnessChecks = append(witnessChecks, witnessHealth{
					root:    root,
					mirror:  mirrorPath,
					pending: wc.MonitoringPrefix != "",
					staging: wc.Staging,
				})
			}
		}
	}

	var logsJSONPrefix string
	if c.LogsJSONPrefix != "" {
		logsJSONPrefix = strings.TrimSuffix(c.LogsJSONPrefix, "/")
		prefix, err := parsePrefix(logsJSONPrefix)
		if err != nil {
			fatalError(logger, "invalid LogsJSONPrefix", "err", err)
		}
		logsJSONPrefix = prefix.Host + prefix.Path
		acmeHosts = append(acmeHosts, prefix.Hostname())
	}
	mux.HandleFunc("GET "+logsJSONPrefix+"/logs.json", func(w http.ResponseWriter, r *http.Request) {
		reused := reused.LabelFromContext(r.Context())
		client := clientFromContext(r.Context())
		family := familyFromContext(r.Context())
		reqCount.WithLabelValues("", "logs.json", client, family, reused, "200").Inc()

		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")

		var logs []string
		for log := range roots {
			prefix := strings.TrimSuffix(log.MonitoringPrefix, "/")
			logs = append(logs, prefix+"/log.v3.json")
		}
		slices.Sort(logs)
		json.NewEncoder(w).Encode(struct {
			OperatorName string   `json:"operator_name,omitempty"`
			Logs         []string `json:"logs"`
		}{
			OperatorName: c.OperatorName,
			Logs:         logs,
		})
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusOK
		buf := &bytes.Buffer{}
		for log, root := range roots {
			if err := checkLog(root); err != nil {
				if errors.Is(err, errLogSunset) {
					fmt.Fprintf(buf, "%s: OK (read-only)\n", log.ShortName)
				} else if log.Staging {
					fmt.Fprintf(buf, "%s: %v (ignored because it's staging)\n", log.ShortName, err)
				} else {
					status = http.StatusInternalServerError
					fmt.Fprintf(buf, "%s: %v\n", log.ShortName, err)
				}
			} else {
				fmt.Fprintf(buf, "%s: OK\n", log.ShortName)
			}
		}

		for _, wh := range witnessChecks {
			kind := "witness"
			if wh.mirror != "" {
				kind = "mirror"
			}
			err := wh.loadVerifiers()
			var hashes []string
			if err == nil {
				hashes, err = wh.hashes()
			}
			if err != nil {
				if wh.staging {
					fmt.Fprintf(buf, "%s: %v (ignored)\n", kind, err)
				} else {
					status = http.StatusInternalServerError
					fmt.Fprintf(buf, "%s: %v\n", kind, err)
				}
				continue
			}
			for _, hash := range hashes {
				origin, err := wh.check(r.Context(), hash)
				// Label with the verified origin, falling back to the directory
				// name if we couldn't get that far.
				label := kind + " " + hash
				if origin != "" {
					label = kind + " " + origin
				}
				if err != nil {
					if wh.staging {
						fmt.Fprintf(buf, "%s: %v (ignored)\n", label, err)
					} else {
						status = http.StatusInternalServerError
						fmt.Fprintf(buf, "%s: %v\n", label, err)
					}
				} else {
					fmt.Fprintf(buf, "%s: OK\n", label)
				}
			}
		}

		reused := reused.LabelFromContext(r.Context())
		client := clientFromContext(r.Context())
		family := familyFromContext(r.Context())
		reqCount.WithLabelValues("", "health", client, family, reused, strconv.Itoa(status)).Inc()

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		io.Copy(w, buf)
	})

	handler := promhttp.InstrumentHandlerInFlight(reqInFlight, mux)
	handler = heavyhitter.NewHandler(handler)
	handler = newClientContextHandler(handler)
	handler = reused.NewHandler(handler)
	handler = clientaddr.NewHandler(c.TrustReverseProxy, handler)
	s := &http.Server{
		Handler:      handler,
		ConnContext:  reused.ConnContext,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 15 * time.Second,
		ErrorLog:     stdlog.HTTPErrorLog,
	}
	if *testCertFlag {
		cert, err := tls.LoadX509KeyPair("skylight.pem", "skylight-key.pem")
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
	serveGroup, ctx := errgroup.WithContext(ctx)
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
	<-ctx.Done()

	// Close instead of Shutdown because rejecting new requests during shutdown
	// is as bad as rejecting in-flight requests now, and it can take much
	// longer to drain in-flight requests due to the [newRateLimitHandler] queue.
	if err := s.Close(); err != nil {
		logger.Error("Close error", "err", err)
	}
	if err := serveGroup.Wait(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("serve error", "err", err)
		os.Exit(1)
	}
}

// filesOnlyFS hides directories, so [http.FileServerFS] serves 404s instead
// of directory listings (and of redirects to them). Directories are not part
// of the tlog-tiles API surface.
type filesOnlyFS struct {
	fsys fs.FS
}

func (f filesOnlyFS) Open(name string) (fs.File, error) {
	file, err := f.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if info.IsDir() {
		file.Close()
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return file, nil
}

func parsePrefix(prefix string) (*url.URL, error) {
	prefix = strings.TrimSuffix(prefix, "/")
	p, err := url.Parse(prefix)
	if err != nil {
		return nil, err
	}
	if p.Scheme != "https" {
		return nil, fmt.Errorf("must use https scheme: %s", prefix)
	}
	if p.Host == "" {
		return nil, fmt.Errorf("must have a host: %s", prefix)
	}
	return p, nil
}

type logInfo struct {
	Name         string `json:"description"`
	PublicKeyDER []byte `json:"key"`
	Interval     struct {
		NotAfterLimit string `json:"end_exclusive"`
	} `json:"temporal_interval"`
	FinalTree struct {
		RootHash  []byte `json:"sha256_root_hash"`
		Size      int64  `json:"tree_size"`
		Timestamp int64  `json:"timestamp"`
	} `json:"final_tree_head,omitzero"`
}

var errLogSunset = errors.New("log is read-only")

func checkLog(root *os.Root) error {
	logJSON, err := fs.ReadFile(root.FS(), "log.v3.json")
	if err != nil {
		return fmt.Errorf("failed to read log.v3.json: %w", err)
	}
	var log logInfo
	if err := json.Unmarshal(logJSON, &log); err != nil {
		return fmt.Errorf("failed to parse log.v3.json: %w", err)
	}
	key, err := x509.ParsePKIXPublicKey(log.PublicKeyDER)
	if err != nil {
		return fmt.Errorf("failed to parse public key: %w", err)
	}
	verifier, err := sunlight.NewRFC6962Verifier(log.Name, key)
	if err != nil {
		return fmt.Errorf("failed to create verifier: %w", err)
	}
	signedCheckpoint, err := fs.ReadFile(root.FS(), "checkpoint")
	if err != nil {
		return fmt.Errorf("failed to read checkpoint: %w", err)
	}
	n, err := note.Open(signedCheckpoint, note.VerifierList(verifier))
	if err != nil {
		return fmt.Errorf("failed to verify checkpoint note: %w", err)
	}
	checkpoint, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return fmt.Errorf("failed to parse checkpoint: %w", err)
	}
	if checkpoint.Origin != log.Name {
		return fmt.Errorf("origin mismatch: %q != %q", checkpoint.Origin, log.Name)
	}
	t, err := sunlight.RFC6962SignatureTimestamp(n.Sigs[0])
	if err != nil {
		return fmt.Errorf("failed to parse signature timestamp: %w", err)
	}
	notAfterLimit, err := time.Parse(time.RFC3339, log.Interval.NotAfterLimit)
	if err != nil {
		return fmt.Errorf("failed to parse NotAfterLimit: %w", err)
	}
	if time.Since(notAfterLimit) > 7*24*time.Hour+3*time.Second {
		if log.FinalTree.RootHash == nil {
			return fmt.Errorf("log is past NotAfterLimit + 1 week and has no final tree")
		}
		if !bytes.Equal(log.FinalTree.RootHash, checkpoint.Hash[:]) {
			return fmt.Errorf("mismatching final tree hash")
		}
		if log.FinalTree.Size != checkpoint.N {
			return fmt.Errorf("mismatching final tree size")
		}
		if log.FinalTree.Timestamp != t {
			return fmt.Errorf("mismatching final tree timestamp")
		}
		// The log is read-only, so the checkpoint can be old.
		return errLogSunset
	}
	if ct := time.UnixMilli(t); time.Since(ct) > 5*time.Second {
		return fmt.Errorf("checkpoint is too old: %v", ct)
	}
	return nil
}

type witnessHealth struct {
	root    *os.Root // witness LocalDirectory
	staging bool

	// mirror is the mirror cosigner's Path subdirectory, or "" for witness checks.
	mirror string

	// pending indicates that witness cosigners also publish pending checkpoints
	// under root, which the mirror must not get ahead of.
	pending bool

	// verifier and witnessVerifier are populated by loadVerifiers.
	verifier        note.Verifiers
	witnessVerifier note.Verifiers
}

// loadVerifiers loads the verifier keys from the witness.v0.json (or, for a
// mirror, mirror.v0.json) file.
func (wh *witnessHealth) loadVerifiers() error {
	name := "witness.v0.json"
	if wh.mirror != "" {
		name = wh.mirror + "/mirror.v0.json"
	}
	v, err := parseVerifiers(wh.root, name)
	if err != nil {
		return err
	}
	wh.verifier = v
	if wh.pending {
		// The pending checkpoints are signed by the witness cosigner.
		wv, err := parseVerifiers(wh.root, "witness.v0.json")
		if err != nil {
			return err
		}
		wh.witnessVerifier = wv
	}
	return nil
}

// parseVerifiers reads the verifier_keys of a witness.v0.json or
// mirror.v0.json file.
func parseVerifiers(root *os.Root, name string) (note.Verifiers, error) {
	j, err := fs.ReadFile(root.FS(), name)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", name, err)
	}
	var info struct {
		VerifierKeys []string `json:"verifier_keys"`
	}
	if err := json.Unmarshal(j, &info); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", name, err)
	}
	if len(info.VerifierKeys) == 0 {
		return nil, fmt.Errorf("%s lists no verifier keys", name)
	}
	var verifiers []note.Verifier
	for _, vkey := range info.VerifierKeys {
		v, err := parseVerifier(vkey)
		if err != nil {
			return nil, fmt.Errorf("invalid verifier key in %s: %w", name, err)
		}
		verifiers = append(verifiers, v)
	}
	return note.VerifierList(verifiers...), nil
}

// hashes returns the origin-hash subdirectories of the witness directory, each
// identifying a log. Non-hash entries (such as the "mirror" subdirectory of a
// mirror witness) are skipped.
func (wh witnessHealth) hashes() ([]string, error) {
	entries, err := fs.ReadDir(wh.root.FS(), cmp.Or(wh.mirror, "."))
	if err != nil {
		return nil, fmt.Errorf("failed to enumerate logs: %w", err)
	}
	var hashes []string
	for _, e := range entries {
		if e.IsDir() && isOriginHash(e.Name()) {
			hashes = append(hashes, e.Name())
		}
	}
	return hashes, nil
}

// check verifies the checkpoint served for the log whose origin hashes to hash,
// and for a mirror also the presence and validity of the right-edge tiles. It
// returns the origin once verified, so the caller can label a later failure.
func (wh witnessHealth) check(ctx context.Context, hash string) (string, error) {
	signedCheckpoint, err := fs.ReadFile(wh.root.FS(), path.Join(wh.mirror, hash, "checkpoint"))
	if err != nil {
		return "", fmt.Errorf("failed to read checkpoint: %w", err)
	}
	n, err := note.Open(signedCheckpoint, wh.verifier)
	if err != nil {
		return "", fmt.Errorf("failed to verify checkpoint: %w", err)
	}
	checkpoint, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return "", fmt.Errorf("failed to parse checkpoint: %w", err)
	}
	origin := checkpoint.Origin
	if h := witness.OriginHash(origin); h != hash {
		return origin, fmt.Errorf("origin %q hashes to %s, not %s", origin, h, hash)
	}
	if wh.mirror == "" {
		return origin, nil
	}

	// Read the right-edge hashes of the mirror tree through a verifying tile
	// reader, which loads them from the served tiles and checks them against the
	// signed checkpoint. This confirms the right-edge tiles exist and are valid.
	sub, err := fs.Sub(wh.root.FS(), "mirror/"+hash)
	if err != nil {
		return origin, err
	}
	tr, err := torchwood.NewTileFS(sub)
	if err != nil {
		return origin, err
	}
	hr := torchwood.TileHashReaderWithContext(ctx, checkpoint.Tree, tr)
	if edge := torchwood.RightEdge(checkpoint.N); len(edge) > 0 {
		if _, err := hr.ReadHashes(edge); err != nil {
			return origin, fmt.Errorf("failed to verify right-edge tiles: %w", err)
		}
	}

	if !wh.pending {
		return origin, nil
	}

	// The mirror checkpoint must never be ahead of the pending witness
	// checkpoint, which is signed by the witness cosigner and always present for
	// a mirrored log (see c2sp.org/tlog-mirror).
	signedPending, err := fs.ReadFile(wh.root.FS(), hash+"/checkpoint")
	if err != nil {
		return origin, fmt.Errorf("failed to read pending checkpoint: %w", err)
	}
	pn, err := note.Open(signedPending, wh.witnessVerifier)
	if err != nil {
		return origin, fmt.Errorf("failed to verify pending checkpoint: %w", err)
	}
	pending, err := torchwood.ParseCheckpoint(pn.Text)
	if err != nil {
		return origin, fmt.Errorf("failed to parse pending checkpoint: %w", err)
	}
	if pending.Origin != origin {
		return origin, fmt.Errorf("pending checkpoint origin %q does not match mirror origin %q", pending.Origin, origin)
	}
	if checkpoint.N > pending.N {
		return origin, fmt.Errorf("mirror checkpoint size %d is ahead of pending checkpoint size %d", checkpoint.N, pending.N)
	}
	return origin, nil
}

func isOriginHash(name string) bool {
	b, err := hex.DecodeString(name)
	return err == nil && len(b) == sha256.Size && strings.ToLower(name) == name
}

func parseVerifier(vkey string) (note.Verifier, error) {
	if v, err := note.NewVerifier(vkey); err == nil {
		return v, nil
	}
	return torchwood.NewCosignatureVerifier(vkey)
}

func fatalError(logger *slog.Logger, msg string, args ...any) {
	logger.Error(msg, args...)
	os.Exit(1)
}
