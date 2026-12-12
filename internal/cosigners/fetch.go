package cosigners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"filippo.io/sunlight/internal/durable"
	"github.com/prometheus/client_golang/prometheus"
)

// PublishedURL is the URL prefix of the list published by Chrome.
const PublishedURL = "https://www.gstatic.com/mtcs/cosigners/v1"

const (
	// refreshInterval is how often the list is fetched. The Chrome
	// Quantum-resistant Root Program Policy, Section 3.2.2, says changes
	// should be applied within 24 hours, and must be applied within 72 hours.
	refreshInterval = 1 * time.Hour

	// retryInterval is how long to wait after a failed fetch.
	retryInterval = 5 * time.Minute

	// maxSize is the maximum size of each file. The largest, cosigners.pem,
	// is about 2 kB per cosigner.
	maxSize = 8 << 20 // 8 MB
)

// errImplausible means a list has no issuers that can be used. The published
// list always has some, so this is a truncated or mistaken response.
var errImplausible = errors.New("the list has no valid issuers")

// A Fetcher holds the current version of the list published by Chrome.
//
// The list is fetched over HTTPS by [Fetcher.Run] every hour, and is cached
// on disk, so restarts don't depend on the network. The list never expires:
// if it can't be fetched, the last version stays in use, and
// cosigners_fetch_timestamp_seconds stops advancing.
//
// A Fetcher must be made with [Open]. It is safe for concurrent use, except
// that only one call to [Fetcher.Run] may be active at a time.
type Fetcher struct {
	dir    string
	url    string
	client *http.Client
	logger *slog.Logger

	fetchTime   prometheus.Gauge
	fetchErrors prometheus.Counter
	skipped     prometheus.Gauge

	mu       sync.RWMutex
	jsonData []byte
	pemData  []byte
	list     *List
	fetched  time.Time
}

type Config struct {
	// Dir is the path to the directory where the list is cached.
	// It will be created if it doesn't already exist.
	Dir string

	// URL is the URL prefix of the two files of the list, without a
	// trailing slash. If empty, [PublishedURL] is used.
	URL string

	// Client is the HTTP client used to fetch the list.
	// If nil, a client with a 30-second timeout is used.
	Client *http.Client

	Logger *slog.Logger
}

// Open loads the list cached in Config.Dir. If there is none, [Fetcher.List]
// returns nil until [Fetcher.Run] fetches it.
func Open(c Config) (*Fetcher, error) {
	if c.Dir == "" {
		return nil, errors.New("missing Dir")
	}
	if err := durable.MkdirAll(c.Dir, 0o755); err != nil {
		return nil, err
	}
	f := &Fetcher{
		dir:    c.Dir,
		url:    c.URL,
		client: c.Client,
		logger: c.Logger,
		fetchTime: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "cosigners_fetch_timestamp_seconds",
			Help: "Unix time the list of cosigners was last fetched successfully.",
		}),
		fetchErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "cosigners_fetch_errors_total",
			Help: "Number of failed attempts to fetch the list of cosigners.",
		}),
		skipped: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "cosigners_skipped_issuers",
			Help: "Number of issuers in the list of cosigners that are invalid or have no key.",
		}),
	}
	if f.url == "" {
		f.url = PublishedURL
	}
	if f.client == nil {
		f.client = &http.Client{Timeout: 30 * time.Second}
	}
	client := *f.client
	checkRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to non-HTTPS URL %q", req.URL)
		}
		if checkRedirect != nil {
			return checkRedirect(req, via)
		}
		// Preserve the default http.Client redirect limit.
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	f.client = &client
	if f.logger == nil {
		f.logger = slog.New(slog.DiscardHandler)
	}

	jsonPath, pemPath := filepath.Join(f.dir, jsonFile), filepath.Join(f.dir, pemFile)
	jsonData, err := os.ReadFile(jsonPath)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	pemData, err := os.ReadFile(pemPath)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(jsonPath)
	if err != nil {
		return nil, err
	}
	// Only checked lists are cached, so this is corruption.
	list, err := check(jsonData, pemData)
	if err != nil {
		f.logger.Error("ignoring invalid cached list of cosigners", "dir", f.dir, "err", err)
		return f, nil
	}
	f.set(jsonData, pemData, list, info.ModTime())
	return f, nil
}

// check parses a list, and reports whether it can replace the current
// version.
func check(jsonData, pemData []byte) (*List, error) {
	list, err := Parse(jsonData, pemData)
	if err != nil {
		return nil, err
	}
	if len(list.Issuers) == 0 {
		return nil, errors.Join(append([]error{errImplausible}, list.Skipped...)...)
	}
	return list, nil
}

func (f *Fetcher) set(jsonData, pemData []byte, list *List, fetched time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jsonData, f.pemData, f.list, f.fetched = jsonData, pemData, list, fetched
	f.fetchTime.Set(float64(fetched.Unix()))
	f.skipped.Set(float64(len(list.Skipped)))
}

// Metrics returns the metrics to register for the list.
func (f *Fetcher) Metrics() []prometheus.Collector {
	return []prometheus.Collector{f.fetchTime, f.fetchErrors, f.skipped}
}

// List returns the current version of the list, or nil if it was never
// fetched.
func (f *Fetcher) List() *List {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.list
}

// Run fetches the list if it is missing, and then once an hour, until ctx is
// canceled. Failures are logged and retried. If changed is not nil, it is
// called with every version that is different from the previous one.
func (f *Fetcher) Run(ctx context.Context, changed func(*List)) error {
	for {
		f.mu.RLock()
		fetched := f.fetched
		f.mu.RUnlock()
		wait := refreshInterval - max(time.Since(fetched), 0)
		if fetched.IsZero() || wait <= 0 {
			wait = refreshInterval
			list, err := f.fetch(ctx)
			switch {
			case ctx.Err() != nil:
				return ctx.Err()
			case err != nil:
				f.fetchErrors.Inc()
				f.logger.Error("failed to fetch the list of cosigners", "url", f.url,
					"last_fetched", fetched, "err", err)
				wait = retryInterval
			case list != nil:
				f.logger.Info("fetched a new list of cosigners", "url", f.url,
					"issuers", len(list.Issuers), "skipped", len(list.Skipped))
				for _, err := range list.Skipped {
					f.logger.Warn("skipped an issuer in the list of cosigners", "err", err)
				}
				if changed != nil {
					changed(list)
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// fetch fetches the list. It returns the list if it changed, and nil if it is
// the same as the current version.
func (f *Fetcher) fetch(ctx context.Context) (*List, error) {
	jsonData, err := f.get(ctx, jsonFile)
	if err != nil {
		return nil, err
	}
	pemData, err := f.get(ctx, pemFile)
	if err != nil {
		return nil, err
	}
	list, err := check(jsonData, pemData)
	if err != nil {
		return nil, err
	}

	f.mu.RLock()
	same := f.list != nil && bytes.Equal(jsonData, f.jsonData) && bytes.Equal(pemData, f.pemData)
	f.mu.RUnlock()

	// The modification time of cosigners.json records when the list was
	// fetched. It is set explicitly so that it comes from the same clock it
	// is compared with.
	//
	// The keys are written first. If the process stops between the two
	// writes, the old cosigners.json is left with the new keys, and at worst
	// some of its issuers are skipped until the next fetch.
	jsonPath, pemPath := filepath.Join(f.dir, jsonFile), filepath.Join(f.dir, pemFile)
	now := time.Now()
	if !same {
		if err := durable.WriteFile(pemPath, pemData, 0o644); err != nil {
			return nil, err
		}
		if err := durable.WriteFile(jsonPath, jsonData, 0o644); err != nil {
			return nil, err
		}
	}
	if err := os.Chtimes(jsonPath, now, now); err != nil {
		return nil, err
	}
	f.set(jsonData, pemData, list, now)
	if same {
		return nil, nil
	}
	return list, nil
}

func (f *Fetcher) get(ctx context.Context, file string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", f.url+"/"+file, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "+https://filippo.io/sunlight")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: unexpected status %q", file, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if len(data) > maxSize {
		return nil, fmt.Errorf("%s: response is larger than %d bytes", file, maxSize)
	}
	return data, nil
}
