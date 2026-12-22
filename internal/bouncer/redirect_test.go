package bouncer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
)

func TestStreamDoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var reached atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached.Add(1)
				_, _ = w.Write([]byte(`{"new":[],"deleted":[]}`))
			}))
			defer other.Close()
			// A different host name makes this a cross-host redirect.
			target := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
			lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target+r.URL.Path, status)
			}))
			defer lapi.Close()

			s := newLAPISessionAt(t, config.Config{}, nil, lapi.URL)
			if _, err := s.requestStream(context.Background(), true); err == nil {
				t.Error("a redirect was accepted as a decision stream")
			}
			if n := reached.Load(); n != 0 {
				t.Errorf("the redirect target received %d requests carrying the bouncer key", n)
			}
		})
	}
}
