package firewall

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

// TestCreateBackoffStaysShortWhileLoginsFail: a console that is starting drops
// the session and answers the login with a 404 or 5xx. That is an outage, not
// a refusal of the shard, so the create is retried at the base interval.
func TestCreateBackoffStaysShortWhileLoginsFail(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusBadGateway, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			ctx := context.Background()
			var starting atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/api/auth/login" && starting.Load():
					w.WriteHeader(status)
				case r.URL.Path == "/api/auth/login":
					http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "session"})
				case r.URL.Path != "/":
					w.WriteHeader(http.StatusUnauthorized)
				}
			}))
			defer srv.Close()
			client, err := controller.NewClient(ctx, controller.ClientConfig{
				BaseURL: srv.URL, Username: "admin", Password: "secret", Timeout: 5 * time.Second,
			}, zerolog.Nop())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			starting.Store(true)

			sm := NewShardManager("default", false, 10, managerTestNamer(t), client, testutil.NewMockStore(), zerolog.Nop(), 0, false, "legacy")
			if _, err := sm.Add(ctx, "203.0.113.1"); err != nil {
				t.Fatal(err)
			}
			shard := sm.fam.Shards[0]
			for attempt := 1; attempt <= 4; attempt++ {
				if err := sm.FlushDirty(ctx); err == nil || errors.Is(err, ErrSyncDeferred) {
					t.Fatalf("attempt %d: FlushDirty = %v, want the failed login", attempt, err)
				}
				if wait := time.Until(shard.createRetryAt); wait > createBackoffBase {
					t.Fatalf("attempt %d: next create in %v, want at most %v", attempt, wait, createBackoffBase)
				}
				shard.createRetryAt = time.Time{}
			}
		})
	}
}
