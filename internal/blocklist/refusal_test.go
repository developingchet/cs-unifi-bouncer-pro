package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOnRefused(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		feed   Feed
		want   string // "" when nothing is refused
	}{
		{"error page", http.StatusOK, "<html>sign in</html>\n", Feed{}, "no valid entries"},
		{"too large", http.StatusOK, "198.51.100.7\n198.51.100.8\n", Feed{MaxBytes: 5}, "exceeds 5 bytes"},
		{"no country matches", http.StatusOK, "198.51.100.7 # CN\n",
			Feed{Include: map[string]struct{}{"RU": {}}}, "country filter matched none"},
		{"usable", http.StatusOK, "198.51.100.7\n", Feed{}, ""},
		{"server error", http.StatusBadGateway, "", Feed{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			feed := tt.feed
			feed.URL = srv.URL + "/list?token=hidden"
			mgr, _ := newFeedTestManager(feed)
			var refusals []Refusal
			mgr.OnRefused = func(r Refusal) { refusals = append(refusals, r) }
			mgr.fetchAndApply(context.Background())
			if tt.want == "" {
				if len(refusals) != 0 {
					t.Fatalf("refusals = %+v, want none", refusals)
				}
				return
			}
			if len(refusals) != 1 || !strings.Contains(refusals[0].Reason, tt.want) || refusals[0].Source != feed.sourceKey() {
				t.Fatalf("refusals = %+v, want one about %q", refusals, tt.want)
			}
			if strings.Contains(refusals[0].Host+refusals[0].Reason, "hidden") {
				t.Fatalf("the refusal shows the URL's token: %+v", refusals[0])
			}
		})
	}
}
