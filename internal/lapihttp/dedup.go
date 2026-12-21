package lapihttp

import (
	"net/http"
	"net/url"
	"strings"
)

// decisionStreamPath ends the path of the LAPI's decision stream.
const decisionStreamPath = "/v1/decisions/stream"

// SetAllDecisions asks the LAPI for every decision in query. By default its
// decision stream reports only the longest decision per scope, type and
// value, so a shorter one on the same address is never announced, and the end
// of either can go unreported while the other is active. A LAPI older than
// 1.5 does not know the parameter and ignores it.
func SetAllDecisions(query url.Values) {
	query.Set("dedup", "false")
}

// StreamAllDecisions wraps next so that decision stream requests ask for every
// decision (see SetAllDecisions). Other requests pass through unchanged. The
// stream library has no option for it.
func StreamAllDecisions(next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return streamAllDecisions{next: next}
}

type streamAllDecisions struct{ next http.RoundTripper }

func (t streamAllDecisions) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(req.URL.Path, decisionStreamPath) {
		return t.next.RoundTrip(req)
	}
	req = req.Clone(req.Context())
	query := req.URL.Query()
	SetAllDecisions(query)
	req.URL.RawQuery = query.Encode()
	return t.next.RoundTrip(req)
}
