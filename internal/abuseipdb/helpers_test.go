package abuseipdb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// testStart is where the clock of every test starts.
var testStart = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

const waitLimit = 10 * time.Second

func wantEqual(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", what, got, want)
	}
}

func epoch(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(waitLimit); !condition(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// fakeClock is a clock that moves only when a test advances it.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers map[chan time.Time]time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: testStart, timers: map[chan time.Time]time.Time{}}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Alarm(at time.Time) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	timer := make(chan time.Time, 1)
	if at.After(c.now) {
		c.timers[timer] = at
	} else {
		timer <- c.now
	}
	return timer
}

// sleepUntil waits until something has set a timer for the given time and then
// moves the clock there.
func (c *fakeClock) sleepUntil(t *testing.T, at time.Time) {
	t.Helper()
	eventually(t, "a timer for "+at.String(), func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, due := range c.timers {
			if due.Equal(at) {
				return true
			}
		}
		return false
	})
	c.set(at)
}

func (c *fakeClock) set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
	for timer, due := range c.timers {
		if !due.After(now) {
			timer <- now
			delete(c.timers, timer)
		}
	}
}

// fakeAPI is an AbuseIPDB server that records its requests.
type fakeAPI struct {
	*httptest.Server
	mu      sync.Mutex
	reports []url.Values
	cleared []string
	answer  func(w http.ResponseWriter, r *http.Request)
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	api := &fakeAPI{}
	api.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		api.mu.Lock()
		if r.Method == http.MethodDelete {
			api.cleared = append(api.cleared, r.URL.Query().Get("ipAddress"))
			api.mu.Unlock()
			_, _ = w.Write([]byte(`{"data":{"numReportsDeleted":2}}`))
			return
		}
		api.reports = append(api.reports, r.PostForm)
		answer := api.answer
		api.mu.Unlock()
		if answer != nil {
			answer(w, r)
		}
	}))
	t.Cleanup(api.Close)
	return api
}

func (a *fakeAPI) respond(answer func(w http.ResponseWriter, r *http.Request)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answer = answer
}

// respondStatus answers every report with a status and headers, given as name
// and value in turn.
func (a *fakeAPI) respondStatus(status int, body string, headers ...string) {
	a.respond(func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

// reported returns the address of every report request so far.
func (a *fakeAPI) reported() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	addrs := []string{}
	for _, form := range a.reports {
		addrs = append(addrs, form.Get("ip"))
	}
	return addrs
}

// harness is a reporter with a fake clock and a fake API.
type harness struct {
	*Reporter
	t     *testing.T
	api   *fakeAPI
	clock *fakeClock
	cfg   Config
	stop  func() // ends Run and waits for it
}

// newHarness opens a reporter. change may adjust its configuration.
func newHarness(t *testing.T, change func(*Config)) *harness {
	t.Helper()
	h := &harness{t: t, api: newFakeAPI(t), clock: newFakeClock(), stop: func() {}}
	h.cfg = Config{
		Path:       filepath.Join(t.TempDir(), "state", "abuseipdb.db"),
		APIKey:     testKey,
		BaseURL:    h.api.URL,
		DailyLimit: 1000,
	}
	if change != nil {
		change(&h.cfg)
	}
	h.open()
	t.Cleanup(func() {
		h.stop()
		_ = h.Close()
	})
	return h
}

func (h *harness) open() {
	h.t.Helper()
	r, err := Open(h.cfg, zerolog.New(zerolog.NewTestWriter(h.t)))
	if err != nil {
		h.t.Fatal(err)
	}
	r.now, r.alarm, r.client.now = h.clock.Now, h.clock.Alarm, h.clock.Now
	h.Reporter = r
}

func (h *harness) run() {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	r := h.Reporter
	go func() { done <- r.Run(ctx) }()
	h.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				h.t.Errorf("Run() = %v", err)
			}
		case <-time.After(waitLimit):
			h.t.Error("Run() did not return")
		}
	})
}

// restart stops the reporter and starts another one on the same database.
func (h *harness) restart(change func(*Config)) {
	h.t.Helper()
	h.stop()
	if err := h.Close(); err != nil {
		h.t.Fatal(err)
	}
	if change != nil {
		change(&h.cfg)
	}
	h.open()
	h.run()
}

// submit hands over new decisions received now.
func (h *harness) submit(decisions ...Decision) { h.Submit(decisions, h.clock.Now(), false) }

// waitStatus waits until the status meets the condition and returns it.
func (h *harness) waitStatus(what string, condition func(Status) bool) Status {
	h.t.Helper()
	var s Status
	eventually(h.t, what, func() bool {
		s = h.Status()
		return condition(s)
	})
	return s
}

func (h *harness) waitReports(addrs ...string) {
	h.t.Helper()
	eventually(h.t, "the reports", func() bool { return len(h.api.reported()) >= len(addrs) })
	wantEqual(h.t, "reports", h.api.reported(), addrs)
}

// waitDrained waits until every submitted decision is recorded and the queue is
// empty.
func (h *harness) waitDrained() {
	h.t.Helper()
	eventually(h.t, "an empty queue", func() bool { return len(h.blocks) == 0 && h.Status().Queued == 0 })
}

func (h *harness) waitPaused(reason string) Status {
	h.t.Helper()
	return h.waitStatus("a pause for "+reason, func(s Status) bool { return s.PauseReason == reason })
}
