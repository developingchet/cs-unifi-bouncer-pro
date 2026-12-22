package bouncer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/lapihttp"
)

func TestDecisionRequests(t *testing.T) {
	stream := func(startup bool) func(*lapiSession) error {
		return func(s *lapiSession) error {
			_, err := s.requestStream(context.Background(), startup)
			return err
		}
	}
	list := func(s *lapiSession) error {
		_, _, err := s.fetchActiveDecisions(context.Background())
		return err
	}
	tests := []struct {
		name, base string
		send       func(*lapiSession) error
		want       string
	}{
		{"first stream request", "", stream(true), "/v1/decisions/stream?dedup=false&startup=true"},
		{"later stream request", "/", stream(false), "/v1/decisions/stream?dedup=false&startup=false"},
		{"decision list", "", list, "/v1/decisions?dedup=false"},
		{"below a path prefix", "/crowdsec/", list, "/crowdsec/v1/decisions?dedup=false"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *http.Request
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r
				if strings.HasSuffix(r.URL.Path, "/stream") {
					_, _ = w.Write([]byte(`{"new":null,"deleted":null}`))
					return
				}
				_, _ = w.Write([]byte("null"))
			}))
			defer srv.Close()
			if err := tt.send(newLAPISessionAt(t, config.Config{}, nil, srv.URL+tt.base)); err != nil {
				t.Fatal(err)
			}
			if got.Method != http.MethodGet || got.URL.String() != tt.want {
				t.Errorf("request = %s %s, want GET %s", got.Method, got.URL, tt.want)
			}
			if key := got.Header.Get("X-Api-Key"); key != "test-key" {
				t.Errorf("X-Api-Key = %q", key)
			}
			if agent := got.Header.Get("User-Agent"); agent != lapihttp.UserAgent(BinaryVersion) {
				t.Errorf("User-Agent = %q", agent)
			}
		})
	}
}

func TestDecisionRequestReportsLAPIStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"access forbidden"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	s := newLAPISessionAt(t, config.Config{}, nil, srv.URL)
	if _, err := s.requestStream(context.Background(), true); err == nil || !strings.Contains(err.Error(), "403 Forbidden") {
		t.Errorf("error = %v, want the 403 status", err)
	}
}
