package bouncer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/lapihttp"
)

// handlerTransport answers requests from a handler without a network, so a
// test can run on synctest's clock.
type handlerTransport struct{ http.Handler }

func (h handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotFirstResponseByte != nil {
		trace.GotFirstResponseByte()
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	return rec.Result(), nil
}

// slowFlush is a controller whose writes take the given time.
type slowFlush struct {
	mockFirewallManager
	takes atomic.Int64
}

func (f *slowFlush) SyncDirty(ctx context.Context, _ []string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Duration(f.takes.Load())):
		return nil
	}
}

// newSynctestSession is newLAPISession without a network. It must be called
// in a synctest bubble.
func newSynctestSession(t *testing.T, cfg config.Config) (*lapiSession, *slowFlush) {
	t.Helper()
	s := newLAPISessionAt(t, cfg, &fakeLAPI{}, "http://lapi.invalid")
	s.streamBnc.APIClient.GetClient().Transport = lapihttp.StreamAllDecisions(handlerTransport{s.lapi})
	s.lapiResyncHTTP.Transport = handlerTransport{s.lapi}
	flush := &slowFlush{}
	s.fwMgr = flush
	return s, flush
}

// start runs the decision stream until the test ends and waits for its first
// block to be applied.
func (s *lapiSession) start() {
	s.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.processStream(ctx) }()
	s.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			s.t.Errorf("processStream = %v, want nil on shutdown", err)
		}
	})
	synctest.Wait()
}

// The end of a decision is worked out from the time the LAPI answered, also
// when its block had to wait behind one that was slow to apply.
func TestDurationOverrideOutlivesDecisionFromDelayedBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, flush := newSynctestSession(t, config.Config{BlockScenarioDurationMap: map[string]time.Duration{"ssh-bf": 168 * time.Hour}})
		s.start()
		time.Sleep(time.Second)
		// The poll at 30s is held up until 150s, the one at 60s waits for it.
		flush.takes.Store(int64(2 * time.Minute))
		time.Sleep(40 * time.Second)
		s.lapi.add(testIP, "crowdsec", "ssh-bf", 20*time.Minute)
		time.Sleep(100 * time.Second)
		s.wantNoBan(testIP)
		flush.takes.Store(0)
		time.Sleep(20 * time.Second)
		s.wantBan(testIP, 168*time.Hour)

		time.Sleep(20 * time.Minute)
		s.wantBan(testIP, 168*time.Hour-20*time.Minute)
	})
}

// A decision deleted well before its end lifts the ban, although the block
// that says so is applied close to that end.
func TestDurationOverrideEndsWithDeletionFromDelayedBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, flush := newSynctestSession(t, config.Config{BlockScenarioDurationMap: map[string]time.Duration{"ssh-bf": 168 * time.Hour}})
		d := s.lapi.add(testIP, "crowdsec", "ssh-bf", 20*time.Minute)
		s.start()
		s.wantBan(testIP, 168*time.Hour)

		time.Sleep(17*time.Minute + time.Second)
		// The poll at 17m30s is held up until 19m30s, the one at 18m waits.
		flush.takes.Store(int64(2 * time.Minute))
		time.Sleep(50 * time.Second)
		s.lapi.delete(d)
		time.Sleep(60 * time.Second)
		flush.takes.Store(0)
		time.Sleep(time.Minute)
		s.wantNoBan(testIP)
	})
}

// A decision that runs out while the LAPI is still working on the list is
// missing from it for that reason, not because it was deleted.
func TestResyncKeepsOverrideOfDecisionEndingWhileListing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newSynctestSession(t, config.Config{BlockScenarioDurationMap: map[string]time.Duration{"ssh-bf": 168 * time.Hour}})
		s.lapi.add(testIP, "crowdsec", "ssh-bf", 20*time.Minute)
		s.lapi.add("203.0.113.10", "crowdsec", "http-probing", 72*time.Hour)
		s.poll()
		time.Sleep(18*time.Minute + 45*time.Second)
		s.lapi.list = func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(90 * time.Second)
			now := time.Now()
			_ = json.NewEncoder(w).Encode(s.lapi.selectDecisions(now, false, func(d *lapiDecision) bool { return d.until.After(now) }))
		}
		s.sync()
		s.wantBan(testIP, 168*time.Hour-20*time.Minute)
	})
}

// The full list is requested until one was delivered, failures are retried,
// and a response nobody has taken yet holds the next request back.
func TestPollStreamRequestsAndRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newSynctestSession(t, config.Config{})
		type request struct {
			at      time.Duration
			startup bool
		}
		var requests []request
		start := time.Now()
		s.streamBnc.APIClient.GetClient().Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests = append(requests, request{time.Since(start), r.URL.Query().Get("startup") == "true"})
			if n := len(requests); n <= 2 || n == 4 {
				http.Error(w, `{"message":"unavailable"}`, http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(models.DecisionsStreamResponse{})
		})}
		ctx, cancel := context.WithCancel(context.Background())
		blocks := make(chan decisionBlock)
		done := make(chan error, 1)
		go func() { done <- s.pollStream(ctx, blocks) }()

		for _, want := range []time.Duration{20 * time.Second, 60 * time.Second} {
			block := <-blocks
			if got := block.at.Sub(start); got != want {
				t.Errorf("block answered after %s, want %s", got, want)
			}
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		want := []request{
			{0, true}, {10 * time.Second, true}, {20 * time.Second, true},
			{30 * time.Second, false}, {60 * time.Second, false}, {90 * time.Second, false},
		}
		if !slices.Equal(requests, want) {
			t.Errorf("requests = %v, want %v", requests, want)
		}

		// The response from 90s is still waiting to be taken.
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("pollStream = %v, want context.Canceled", err)
		}
	})
}

// A large list takes a while to arrive after the LAPI has answered.
func TestRequestStreamReportsWhenTheLAPIAnswered(t *testing.T) {
	listSent := make(chan time.Time, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"new":[],`))
		w.(http.Flusher).Flush()
		time.Sleep(300 * time.Millisecond)
		listSent <- time.Now()
		_, _ = w.Write([]byte(`"deleted":[]}`))
	}))
	defer srv.Close()
	b := newLAPISessionAt(t, config.Config{}, &fakeLAPI{}, srv.URL)
	asked := time.Now()
	block, err := b.requestStream(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if sent := <-listSent; block.at.Before(asked) || !block.at.Before(sent) {
		t.Errorf("answered at %s, want a time between the request at %s and the end of the list at %s", block.at, asked, sent)
	}
}
