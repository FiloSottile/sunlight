package ctlog

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// rejectedSourcesPerError is the number of sources remembered for each error.
const rejectedSourcesPerError = 16

// rejected holds, for each error category, the latest invalid submission from
// each of the last rejectedSourcesPerError sources that got that error, most
// recent first.
var rejected struct {
	sync.Mutex
	m map[string][]*rejectedSubmission
}

type rejectedSubmission struct {
	// Error is the error category, like the error label of the metrics, and
	// Message is the error returned to the client.
	Error   string `json:"error"`
	Message string `json:"message"`

	// Source is the IPv4 address or IPv6 /64 of the client, see
	// [clientaddr.Source].
	Source string `json:"source"`

	// Count is the number of submissions from Source rejected with Error since
	// First. If a source is pushed out by other sources, it resets to zero.
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	Latest time.Time `json:"latest"`

	// The following fields describe the latest submission.
	Log       string `json:"log"`
	Endpoint  string `json:"endpoint"`
	UserAgent string `json:"user_agent"`

	// Chain is the submitted chain. If the request could not be parsed or had
	// no chain, Body is the request body.
	Chain [][]byte `json:"chain,omitempty"`
	Body  []byte   `json:"body,omitempty"`
}

// recordRejected remembers a submission rejected as invalid. The body and the
// chain are retained, not copied.
func recordRejected(log string, precert bool, source netip.Prefix, userAgent string, err error, body []byte, chain [][]byte) {
	category := errorCategory(err)
	endpoint := "add-chain"
	if precert {
		endpoint = "add-pre-chain"
	}
	// A User-Agent can be as large as the request headers.
	if len(userAgent) > 256 {
		userAgent = strings.Clone(userAgent[:256])
	}
	now := time.Now().UTC()
	s := &rejectedSubmission{
		Error: category, Message: err.Error(), Source: source.String(),
		Count: 1, First: now, Latest: now,
		Log: log, Endpoint: endpoint, UserAgent: userAgent,
	}
	if len(chain) > 0 {
		s.Chain = chain
	} else {
		s.Body = body
	}

	rejected.Lock()
	defer rejected.Unlock()
	if rejected.m == nil {
		rejected.m = make(map[string][]*rejectedSubmission)
	}
	// The submission takes the place of the previous one from the same source,
	// or of the oldest one if there is no room.
	submissions := rejected.m[category]
	i := slices.IndexFunc(submissions, func(o *rejectedSubmission) bool { return o.Source == s.Source })
	switch {
	case i >= 0:
		s.Count, s.First = submissions[i].Count+1, submissions[i].First
	case len(submissions) < rejectedSourcesPerError:
		submissions = append(submissions, nil)
		i = len(submissions) - 1
	default:
		i = len(submissions) - 1
	}
	copy(submissions[1:i+1], submissions[:i])
	submissions[0] = s
	rejected.m[category] = submissions
}

func RejectedSubmissionsHandler(w http.ResponseWriter, r *http.Request) {
	rejected.Lock()
	var submissions []*rejectedSubmission
	for _, category := range slices.Sorted(maps.Keys(rejected.m)) {
		submissions = append(submissions, rejected.m[category]...)
	}
	rejected.Unlock()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	enc := json.NewEncoder(w)
	for _, s := range submissions {
		if err := enc.Encode(s); err != nil {
			return
		}
	}
}
