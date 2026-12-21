package lapihttp

import (
	"net/http"
	"net/url"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestStreamAllDecisionsOnlyChangesStreamRequests(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want url.Values
	}{
		{"stream", "http://lapi.example:8080/v1/decisions/stream?startup=true&community_pull=false",
			url.Values{"startup": {"true"}, "community_pull": {"false"}, "dedup": {"false"}}},
		{"stream below a path prefix", "http://lapi.example/crowdsec/v1/decisions/stream",
			url.Values{"dedup": {"false"}}},
		{"decision list", "http://lapi.example:8080/v1/decisions?limit=1", url.Values{"limit": {"1"}}},
		{"usage metrics", "http://lapi.example:8080/v1/usage-metrics", url.Values{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got url.Values
			rt := StreamAllDecisions(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				got = req.URL.Query()
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
			}))
			req, err := http.NewRequest(http.MethodGet, tt.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if got.Encode() != tt.want.Encode() {
				t.Errorf("query = %q, want %q", got.Encode(), tt.want.Encode())
			}
			if req.URL.String() != tt.url {
				t.Errorf("caller's request changed to %s", req.URL)
			}
		})
	}
}
