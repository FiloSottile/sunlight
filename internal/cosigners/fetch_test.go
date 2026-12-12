package cosigners_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/sunlight/internal/cosigners"
	"github.com/prometheus/client_golang/prometheus"
)

// upstream is a fake of the server of the published list.
type upstream struct {
	mu       sync.Mutex
	json     []byte
	pem      []byte
	down     bool
	requests int // for cosigners.json
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if r.Host != "www.gstatic.com" {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/mtcs/cosigners/v1/cosigners.json" {
		u.requests++
	}
	switch {
	case u.down:
		http.Error(w, "down for maintenance", http.StatusServiceUnavailable)
	case r.URL.Path == "/mtcs/cosigners/v1/cosigners.json":
		w.Write(u.json)
	case r.URL.Path == "/mtcs/cosigners/v1/cosigners.pem":
		w.Write(u.pem)
	default:
		http.NotFound(w, r)
	}
}

func (u *upstream) set(t testing.TB, issuers ...cosigners.Issuer) {
	t.Helper()
	jsonData, pemData := marshal(t, issuers...)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.json, u.pem = jsonData, pemData
}

func (u *upstream) setDown(down bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.down = down
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.requests
}

// changes records the lists passed to the callback of [cosigners.Fetcher.Run].
type changes struct {
	mu    sync.Mutex
	lists []*cosigners.List
}

func (c *changes) changed(l *cosigners.List) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lists = append(c.lists, l)
}

func (c *changes) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.lists)
}

// open returns the Fetcher for the list cached in dir, refreshed from u until
// the test or the returned function ends it. It must be called inside a
// synctest bubble.
func open(t *testing.T, dir string, u *upstream) (f *cosigners.Fetcher, c *changes, stop func()) {
	t.Helper()
	srv := httptest.NewTestServer(t, u)
	f, err := cosigners.Open(cosigners.Config{Dir: dir, Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c = &changes{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.Run(ctx, c.changed)
		close(done)
	}()
	stop = sync.OnceFunc(func() {
		cancel()
		<-done
	})
	t.Cleanup(stop)
	return f, c, stop
}

func metric(t testing.TB, f *cosigners.Fetcher, name string) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(f.Metrics()...)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == name {
			m := family.GetMetric()[0]
			if m.GetGauge() != nil {
				return m.GetGauge().GetValue()
			}
			return m.GetCounter().GetValue()
		}
	}
	t.Fatalf("no metric %s", name)
	return 0
}

func TestFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i1 := newIssuer(t, "66252.99999.1", testRealm)
		i2 := newIssuer(t, "66252.99999.2", testRealm)
		u := &upstream{}
		u.set(t, i1)
		dir := filepath.Join(t.TempDir(), "cosigners")
		srv := httptest.NewTestServer(t, u)
		f, err := cosigners.Open(cosigners.Config{Dir: dir, Client: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		if f.List() != nil {
			t.Error("there is a list before the first fetch")
		}
		c := &changes{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go f.Run(ctx, c.changed)
		synctest.Wait()

		l := f.List()
		if l == nil || len(l.Issuers) != 1 || l.Issuers[0].ID != i1.ID {
			t.Fatalf("got list %+v after the first fetch", l)
		}
		if c.count() != 1 || c.lists[0] != l {
			t.Errorf("the callback was called %d times after the first fetch", c.count())
		}
		if got := metric(t, f, "cosigners_fetch_timestamp_seconds"); got != float64(time.Now().Unix()) {
			t.Errorf("fetch timestamp is %v", got)
		}

		// The list is cached verbatim.
		for file, want := range map[string][]byte{"cosigners.json": u.json, "cosigners.pem": u.pem} {
			if cached, err := os.ReadFile(filepath.Join(dir, file)); err != nil {
				t.Error(err)
			} else if !bytes.Equal(cached, want) {
				t.Errorf("%s is not a copy of the published file", file)
			}
		}

		// The list is fetched again once an hour.
		u.set(t, i1, i2)
		time.Sleep(59 * time.Minute)
		synctest.Wait()
		if u.count() != 1 || len(f.List().Issuers) != 1 {
			t.Error("the list was fetched again within an hour")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if u.count() != 2 || len(f.List().Issuers) != 2 || c.count() != 2 {
			t.Errorf("the list was not updated after an hour: %d requests, %d callbacks", u.count(), c.count())
		}

		// The callback is not called if the list didn't change.
		fetched := metric(t, f, "cosigners_fetch_timestamp_seconds")
		time.Sleep(time.Hour)
		synctest.Wait()
		if u.count() != 3 || c.count() != 2 {
			t.Errorf("unchanged list: %d requests, %d callbacks", u.count(), c.count())
		}
		if got := metric(t, f, "cosigners_fetch_timestamp_seconds"); got != fetched+3600 {
			t.Errorf("fetch timestamp advanced by %v", got-fetched)
		}
		if got := metric(t, f, "cosigners_fetch_errors_total"); got != 0 {
			t.Errorf("got %v fetch errors", got)
		}
	})
}

func TestCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i1 := newIssuer(t, "66252.99999.1", testRealm)
		i2 := newIssuer(t, "66252.99999.2", testRealm)
		u := &upstream{}
		u.set(t, i1)
		dir := t.TempDir()
		f, _, stop := open(t, dir, u)
		synctest.Wait()
		if f.List() == nil {
			t.Fatal("the list was not fetched")
		}
		stop()

		// The cached list is available right away, without fetching it.
		time.Sleep(30 * time.Minute)
		u.setDown(true)
		f, c, stop := open(t, dir, u)
		if l := f.List(); l == nil || len(l.Issuers) != 1 || l.Issuers[0].ID != i1.ID {
			t.Fatalf("got cached list %+v", l)
		}
		synctest.Wait()
		if u.count() != 1 {
			t.Errorf("the list was fetched %d times, want 1", u.count())
		}

		// If the list can't be fetched, the cached one stays in use, and
		// the fetch is retried.
		time.Sleep(3 * 24 * time.Hour)
		synctest.Wait()
		if l := f.List(); l == nil || len(l.Issuers) != 1 {
			t.Errorf("got list %+v while the server is down", l)
		}
		if got := metric(t, f, "cosigners_fetch_errors_total"); got < 100 {
			t.Errorf("got %v fetch errors in three days", got)
		}
		if c.count() != 0 {
			t.Error("the callback was called while the server is down")
		}
		u.set(t, i1, i2)
		u.setDown(false)
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if len(f.List().Issuers) != 2 || c.count() != 1 {
			t.Error("the list was not fetched after the server came back")
		}
		stop()

		// An old cached list is fetched at start.
		time.Sleep(2 * time.Hour)
		u.set(t, i2)
		f, c, _ = open(t, dir, u)
		if len(f.List().Issuers) != 2 {
			t.Error("the cached list is not available")
		}
		synctest.Wait()
		if len(f.List().Issuers) != 1 || c.count() != 1 {
			t.Error("the old cached list was not fetched again at start")
		}
	})
}

func TestBadResponses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i1 := newIssuer(t, "66252.99999.1", testRealm)
		i2 := newIssuer(t, "66252.99999.2", testRealm)
		u := &upstream{}
		u.set(t, i1, i2)
		dir := t.TempDir()
		f, c, _ := open(t, dir, u)
		synctest.Wait()
		if f.List() == nil {
			t.Fatal("the list was not fetched")
		}
		goodJSON, goodPEM := u.json, u.pem
		_, pem2 := marshal(t, i2)

		// A response that can't replace the list is an error, and the list
		// and its cached copy are left alone.
		for name, files := range map[string][2][]byte{
			"truncated cosigners.json": {goodJSON[:len(goodJSON)/2], goodPEM},
			"truncated cosigners.pem":  {goodJSON, goodPEM[:len(goodPEM)*3/4]},
			"no issuers":               {[]byte(`{"issuers": []}`), goodPEM},
			"no keys":                  {goodJSON, nil},
			"huge":                     {append(bytes.Repeat([]byte(" "), 9<<20), goodJSON...), goodPEM},
		} {
			errors := metric(t, f, "cosigners_fetch_errors_total")
			u.mu.Lock()
			u.json, u.pem = files[0], files[1]
			u.mu.Unlock()
			time.Sleep(time.Hour)
			synctest.Wait()
			if got := metric(t, f, "cosigners_fetch_errors_total"); got <= errors {
				t.Errorf("%s: no fetch error", name)
			}
			if len(f.List().Issuers) != 2 || c.count() != 1 {
				t.Errorf("%s: the list was replaced", name)
			}
			if cached, err := os.ReadFile(filepath.Join(dir, "cosigners.json")); err != nil {
				t.Error(err)
			} else if !bytes.Equal(cached, goodJSON) {
				t.Errorf("%s: the cached list was replaced", name)
			}
		}

		// An issuer without a key is skipped, and the rest of the list is
		// used.
		u.mu.Lock()
		u.json, u.pem = goodJSON, pem2
		u.mu.Unlock()
		time.Sleep(time.Hour)
		synctest.Wait()
		l := f.List()
		if len(l.Issuers) != 1 || l.Issuers[0].ID != i2.ID || len(l.Skipped) != 1 || c.count() != 2 {
			t.Errorf("got %d issuers, skipped %v, %d callbacks", len(l.Issuers), l.Skipped, c.count())
		}
		if got := metric(t, f, "cosigners_skipped_issuers"); got != 1 {
			t.Errorf("got %v skipped issuers", got)
		}
	})
}

func TestRedirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i1 := newIssuer(t, "66252.99999.1", testRealm)
		jsonData, pemData := marshal(t, i1)
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Host + r.URL.Path {
			case "www.gstatic.com/mtcs/cosigners/v1/cosigners.json":
				http.Redirect(w, r, "http://plain.example/cosigners.json", http.StatusFound)
			case "www.gstatic.com/mtcs/cosigners/v1/cosigners.pem":
				http.Redirect(w, r, "http://plain.example/cosigners.pem", http.StatusFound)
			case "plain.example/cosigners.json":
				w.Write(jsonData)
			case "plain.example/cosigners.pem":
				w.Write(pemData)
			}
		}))
		f, err := cosigners.Open(cosigners.Config{Dir: t.TempDir(), Client: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go f.Run(ctx, nil)
		synctest.Wait()
		if f.List() != nil {
			t.Error("the list was fetched through a redirect to a plain HTTP URL")
		}
		if got := metric(t, f, "cosigners_fetch_errors_total"); got != 1 {
			t.Errorf("got %v fetch errors", got)
		}
	})
}
