package abuseipdb

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
)

const (
	addrA = "198.51.100.1"
	addrB = "198.51.100.2"
	addrC = "198.51.100.3"
)

const duplicateBody = `{"errors":[{"detail":"You can only report the same IP address once in 15 minutes."}]}`

func skipCount(reason string) float64 {
	return testutil.ToFloat64(skippedTotal.WithLabelValues(reason))
}

func TestOpen_InvalidConfig(t *testing.T) {
	path := t.TempDir() + "/abuseipdb.db"
	for name, cfg := range map[string]Config{
		"no key":   {Path: path, DailyLimit: 1},
		"no path":  {APIKey: testKey, DailyLimit: 1},
		"no limit": {Path: path, APIKey: testKey},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Open(cfg, zerolog.Nop()); err == nil {
				t.Error("Open() succeeded, want an error")
			}
		})
	}
}

func TestReport_Accepted(t *testing.T) {
	h := newHarness(t, nil)
	h.run()
	h.submit(detection(addrA))
	h.waitReports(addrA)
	h.waitDrained()

	h.api.mu.Lock()
	form := h.api.reports[0]
	h.api.mu.Unlock()
	wantEqual(t, "categories", form.Get("categories"), "22,18")
	wantEqual(t, "comment", form.Get("comment"), "CrowdSec detection | scenario: ssh-bf")
	wantEqual(t, "timestamp sent", form.Has("timestamp"), false)
	wantEqual(t, "status", h.Status(), Status{QuotaLimit: 1000, QuotaUsed: 1, LastSuccess: testStart})
	eventually(t, "the metrics", func() bool {
		return testutil.ToFloat64(quotaRemaining) == 999 && testutil.ToFloat64(queueSize) == 0 &&
			testutil.ToFloat64(lastSuccess) == float64(testStart.Unix())
	})
}

func TestReport_CooldownPerAddress(t *testing.T) {
	h := newHarness(t, nil)
	h.run()
	h.submit(detection(addrA))
	h.waitReports(addrA)
	h.waitDrained()

	again := func(uuid string) Decision {
		d := detection(addrA)
		d.UUID = uuid
		return d
	}
	before := skipCount(skipCooldown)
	h.clock.set(testStart.Add(cooldown - time.Second))
	h.submit(again("second"))
	eventually(t, "the skipped decision", func() bool { return skipCount(skipCooldown) == before+1 })

	h.clock.set(testStart.Add(cooldown))
	h.submit(again("second"), again("third"))
	h.waitReports(addrA, addrA)
}

func TestReport_OldestFirst(t *testing.T) {
	h := newHarness(t, nil)
	h.Submit([]Decision{detection(addrC)}, testStart.Add(-time.Hour), false)
	h.Submit([]Decision{detection(addrA)}, testStart.Add(-3*time.Hour), false)
	h.Submit([]Decision{detection(addrB)}, testStart.Add(-2*time.Hour), false)
	for range 3 {
		h.record(t.Context(), <-h.blocks)
	}
	h.run()
	h.waitReports(addrA, addrB, addrC)
}

func TestReport_DetectionBeforeManualDecision(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.ReportManual = true })
	h.run()
	manual := Decision{ID: 1, Origin: "cscli", Scenario: "manual 'ban' from 'web-01'", Scope: "Ip", Type: "ban", Value: addrA, Duration: "4h"}
	h.submit(manual, detection(addrA))
	h.waitReports(addrA)
	h.waitDrained()
	wantEqual(t, "categories", h.api.reports[0].Get("categories"), "22,18")
}

func TestReport_FinalOutcomes(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		quotaUsed int
		cooldown  bool
		lastError string
	}{
		{"duplicate", 429, duplicateBody, 0, true, ""},
		{"invalid", 422, `{"errors":[{"detail":"The ip is invalid."}]}`, 1, false, "HTTP 422: The ip is invalid."},
		{"other client error", 404, ``, 1, false, "HTTP 404: no detail"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.api.respondStatus(tt.status, tt.body)
			h.run()
			h.submit(detection(addrA))
			h.waitReports(addrA)
			h.waitDrained()
			wantEqual(t, "status", h.Status(), Status{QuotaLimit: 1000, QuotaUsed: tt.quotaUsed, LastError: tt.lastError})

			h.api.respondStatus(200, ``)
			d := detection(addrA)
			d.UUID = "second"
			h.submit(d, detection(addrB))
			if tt.cooldown {
				h.waitReports(addrA, addrB)
			} else {
				h.waitReports(addrA, addrA, addrB)
			}
		})
	}
}

// TestReport_Pauses checks for every outcome that pauses sending that no
// request is made until the pause ends, although new decisions arrive.
func TestReport_Pauses(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		headers   []string
		reason    string
		pause     time.Duration
		delivered bool // the report that caused the pause was accepted
	}{
		{"rate limit with Retry-After", 429, []string{"Retry-After", "7200"}, PauseRateLimited, 2 * time.Hour, false},
		{"rate limit with reset", 429, []string{"X-RateLimit-Reset", epoch(testStart.Add(3 * time.Hour))}, PauseRateLimited, 3 * time.Hour, false},
		{"rate limit without headers", 429, nil, PauseRateLimited, time.Minute, false},
		{"last report of the day", 200, []string{"X-RateLimit-Remaining", "0", "X-RateLimit-Reset", epoch(testStart.Add(time.Hour))}, PauseRateLimited, time.Hour, true},
		{"unknown key", 401, nil, PauseKeyRejected, time.Hour, false},
		{"suspended account", 403, nil, PauseKeyRejected, time.Hour, false},
		{"server error", 500, nil, PauseAPIUnavailable, time.Minute, false},
		{"redirect", 302, []string{"Location", "https://example.com/"}, PauseAPIUnavailable, time.Minute, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			type call struct {
				reason string
				until  time.Time
			}
			calls := make(chan call, 10)
			h := newHarness(t, func(c *Config) {
				c.OnPause = func(reason string, until time.Time) { calls <- call{reason, until} }
			})
			h.api.respondStatus(tt.status, ``, tt.headers...)
			h.run()
			h.submit(detection(addrA))
			until := testStart.Add(tt.pause)
			s := h.waitPaused(tt.reason)
			wantEqual(t, "paused until", s.PausedUntil, until)
			wantEqual(t, "call of OnPause", <-calls, call{tt.reason, until})
			if tt.delivered {
				wantEqual(t, "quota used", s.QuotaUsed, 1)
				wantEqual(t, "queued", s.Queued, 0)
			} else {
				wantEqual(t, "quota used", s.QuotaUsed, 0)
				wantEqual(t, "queued", s.Queued, 1)
			}

			h.submit(detection(addrB))
			queued := s.Queued + 1
			h.waitStatus("the second decision", func(s Status) bool { return s.Queued == queued })
			h.clock.set(until.Add(-time.Second))
			h.submit(detection(addrC))
			h.waitStatus("the third decision", func(s Status) bool { return s.Queued == queued+1 })
			wantEqual(t, "requests during the pause", len(h.api.reported()), 1)

			h.api.respondStatus(200, ``)
			h.clock.set(until)
			h.waitDrained()
			wantEqual(t, "requests", len(h.api.reported()), queued+2)
			wantEqual(t, "further calls of OnPause", len(calls), 0)
			wantEqual(t, "pause reason", h.Status().PauseReason, "")
		})
	}
}

func TestReport_BackoffDoubles(t *testing.T) {
	calls := make(chan string, 20)
	h := newHarness(t, func(c *Config) { c.OnPause = func(reason string, _ time.Time) { calls <- reason } })
	h.api.respondStatus(503, ``)
	h.run()
	h.submit(detection(addrA))
	at := testStart
	for i, minutes := range []int{1, 2, 4, 8, 16, 30, 30} {
		at = at.Add(time.Duration(minutes) * time.Minute)
		h.waitStatus("the next pause", func(s Status) bool { return s.PausedUntil.Equal(at) })
		wantEqual(t, "requests", len(h.api.reported()), i+1)
		if i == 6 {
			h.api.respondStatus(429, duplicateBody)
		}
		h.clock.set(at)
	}
	h.waitDrained()
	wantEqual(t, "calls of OnPause", len(calls), 1)

	// Any completed answer starts the backoff over.
	h.api.respondStatus(503, ``)
	h.submit(detection(addrB))
	wantEqual(t, "paused until", h.waitPaused(PauseAPIUnavailable).PausedUntil, at.Add(time.Minute))
	eventually(t, "the second call of OnPause", func() bool { return len(calls) == 2 })
}

func TestQuota_RenewsAtUTCMidnight(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.DailyLimit = 2 })
	h.run()
	h.submit(detection(addrA), detection(addrB), detection(addrC))
	midnight := time.Date(2026, 3, 11, 0, 0, 0, 0, time.UTC)
	s := h.waitPaused(PauseQuotaExhausted)
	wantEqual(t, "paused until", s.PausedUntil, midnight)
	wantEqual(t, "quota used", s.QuotaUsed, 2)
	wantEqual(t, "queued", s.Queued, 1)

	h.clock.set(midnight.Add(-time.Second))
	h.submit(detection("198.51.100.4"))
	h.waitStatus("the fourth decision", func(s Status) bool { return s.Queued == 2 })
	h.waitReports(addrA, addrB)

	h.clock.set(midnight)
	h.waitDrained()
	h.waitReports(addrA, addrB, addrC, "198.51.100.4")
	wantEqual(t, "quota used on the next day", h.Status().QuotaUsed, 2)
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	wantEqual(t, "timestamp of a waiting report", h.api.reports[2].Get("timestamp"), "2026-03-10T12:00:00+00:00")
}

func TestQueue_OldReportsAreDropped(t *testing.T) {
	h := newHarness(t, nil)
	h.api.respondStatus(429, ``, "Retry-After", "86400")
	h.run()
	h.submit(detection(addrA))
	h.waitPaused(PauseRateLimited)
	h.api.respondStatus(200, ``)

	before := skipCount(skipExpired)
	h.clock.set(testStart.Add(maxReportAge + time.Second))
	h.waitDrained()
	h.waitReports(addrA)
	eventually(t, "the dropped report", func() bool { return skipCount(skipExpired) == before+1 })
}

func TestQueue_FullQueueLeavesDecisionsUnhandled(t *testing.T) {
	h := newHarness(t, nil)
	decisions := make([]Decision, maxQueue+1)
	for i := range decisions {
		decisions[i] = detection(fmt.Sprintf("203.0.%d.%d", i/256, i%256))
	}
	before := skipCount(skipQueueFull)
	h.submit(decisions...)
	h.record(t.Context(), <-h.blocks)
	wantEqual(t, "queued", h.Status().Queued, maxQueue)
	wantEqual(t, "skipped", skipCount(skipQueueFull), before+1)

	last := netip.MustParseAddr(decisions[maxQueue].Value)
	if _, err := h.store.withdraw(netip.MustParseAddr(decisions[0].Value)); err != nil {
		t.Fatal(err)
	}
	h.submit(decisions...)
	h.record(t.Context(), <-h.blocks)
	queued, err := h.store.queued(last)
	if err != nil {
		t.Fatal(err)
	}
	wantEqual(t, "the skipped decision is queued once there is room", queued, true)
}

func TestBaseline(t *testing.T) {
	h := newHarness(t, nil)
	h.run()
	h.submit(detection(addrA))
	h.waitReports(addrA)
	wantEqual(t, "baseline before a snapshot", h.Status().BaselineDone, false)

	h.Submit([]Decision{detection(addrA), detection(addrB)}, testStart, true)
	h.waitStatus("the baseline", func(s Status) bool { return s.BaselineDone })
	h.waitDrained()

	// The snapshot after a restart reports only what is new since.
	h.restart(nil)
	h.Submit([]Decision{detection(addrA), detection(addrB), detection(addrC)}, testStart, true)
	h.waitReports(addrA, addrC)
	h.waitDrained()
	h.Submit([]Decision{detection(addrB), detection(addrC), detection("198.51.100.4")}, testStart, true)
	h.waitReports(addrA, addrC, "198.51.100.4")
}

func TestBaseline_EmptySnapshot(t *testing.T) {
	h := newHarness(t, nil)
	h.run()
	h.Submit(nil, testStart, true)
	h.waitStatus("the baseline", func(s Status) bool { return s.BaselineDone })
	h.Submit([]Decision{detection(addrA)}, testStart, true)
	h.waitReports(addrA)
}

// TestBaseline_LooserFilters relaxes every setting that excluded a ban. The bans
// themselves are old by then and must not be published as new ones.
func TestBaseline_LooserFilters(t *testing.T) {
	manual := detection(addrA)
	manual.Origin = "cscli"
	short := detection(addrC)
	short.Duration = "5m"
	excluded := detection("198.51.100.4")
	excluded.Scenario = "crowdsecurity/http-probing"
	bans := []Decision{manual, detection(addrB), short, excluded}

	h := newHarness(t, func(c *Config) {
		c.Whitelist = []netip.Prefix{netip.MustParsePrefix(addrB + "/32")}
		c.ScenarioExclude = []string{"probing"}
		c.MinDuration = time.Hour
	})
	h.run()
	h.Submit(bans[:2], testStart, true)
	h.waitStatus("the baseline", func(s Status) bool { return s.BaselineDone })
	h.submit(bans[2:]...)
	eventually(t, "every ban to be known", func() bool { return keyCount(t, h.store, bucketHandled) == len(bans) })

	h.restart(func(c *Config) {
		c.ReportManual, c.Whitelist, c.ScenarioExclude, c.MinDuration = true, nil, nil, 0
	})
	h.Submit(append(bans, detection("198.51.100.5")), testStart.Add(time.Minute), true)
	h.waitReports("198.51.100.5")
	h.waitDrained()
	wantEqual(t, "reports", h.api.reported(), []string{"198.51.100.5"})
}

func TestBaseline_AfterLongGap(t *testing.T) {
	for _, tt := range []struct {
		name string
		gap  time.Duration
		want []string
	}{
		{"short", maxGap, []string{addrB}},
		{"long", maxGap + time.Second, []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			long := func(addr string) Decision {
				d := detection(addr)
				d.Duration = "720h"
				return d
			}
			h := newHarness(t, nil)
			h.run()
			h.Submit([]Decision{long(addrA)}, testStart, true)
			h.waitStatus("the baseline", func(s Status) bool { return s.BaselineDone })
			h.stop()

			h.clock.set(testStart.Add(tt.gap))
			h.restart(nil)
			h.Submit([]Decision{long(addrA), long(addrB)}, h.clock.Now(), true)
			h.waitStatus("the baseline", func(s Status) bool { return s.BaselineDone })
			h.waitReports(tt.want...)

			h.submit(long(addrC))
			h.waitReports(append(tt.want, addrC)...)
		})
	}
}

// TestLongBan_ReportedOnce delivers the list a ban of 48 hours still appears in
// right after the ban has ended.
func TestLongBan_ReportedOnce(t *testing.T) {
	h := newHarness(t, nil)
	h.run()
	h.Submit(nil, testStart, true)
	ban := detection(addrA)
	ban.Duration = "48h"
	h.submit(ban)
	h.waitReports(addrA)
	h.waitDrained()

	h.clock.set(testStart.Add(48*time.Hour + time.Second))
	ban.Duration = "1s"
	h.Submit([]Decision{ban, detection(addrB)}, testStart.Add(48*time.Hour-time.Second), true)
	h.waitReports(addrA, addrB)
	h.waitDrained()
	wantEqual(t, "reports", h.api.reported(), []string{addrA, addrB})
}

func TestEnded_WithdrawsQueuedReport(t *testing.T) {
	const later = 10 * time.Minute
	left := func(addr, duration string) Decision {
		d := detection(addr)
		d.Duration = duration
		return d
	}
	tests := []struct {
		name   string
		answer func(h *harness, at time.Time)
		want   int // reports left of two
	}{
		{"lifted", func(h *harness, at time.Time) { h.Ended([]Decision{left(addrA, "-1s")}, at) }, 1},
		{"ran out", func(h *harness, at time.Time) { h.Ended([]Decision{left(addrA, "-1s")}, at.Add(4*time.Hour)) }, 2},
		{"another decision", func(h *harness, at time.Time) {
			other := detection(addrA)
			other.UUID = "other"
			h.Ended([]Decision{other}, at)
		}, 2},
		{"other origin", func(h *harness, at time.Time) {
			other := detection(addrA)
			other.Origin = "CAPI"
			h.Ended([]Decision{other}, at)
		}, 2},
		{"missing in a list", func(h *harness, at time.Time) { h.Submit([]Decision{detection(addrB)}, at, true) }, 1},
		{"list from before it was queued", func(h *harness, _ time.Time) {
			h.Submit([]Decision{detection(addrB)}, testStart.Add(-time.Second), true)
		}, 2},
		{"empty list", func(h *harness, at time.Time) { h.Submit(nil, at, true) }, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.api.respondStatus(429, ``, "Retry-After", "7200")
			h.run()
			h.Submit(nil, testStart.Add(-time.Hour), true)
			h.submit(detection(addrA), detection(addrB))
			h.waitPaused(PauseRateLimited)

			h.clock.set(testStart.Add(later))
			tt.answer(h, testStart.Add(later))
			// The marker is recorded after the answer.
			h.submit(detection(addrC))
			eventually(t, "the marker", func() bool {
				queued, err := h.store.queued(netip.MustParseAddr(addrC))
				return err == nil && queued
			})
			wantEqual(t, "queued reports", h.Status().Queued, tt.want+1)
		})
	}
}

func TestRestart_KeepsPauseAndQueue(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		reason  string
		resumed bool
	}{
		{"rate limit", 429, PauseRateLimited, false},
		{"outage", 500, PauseAPIUnavailable, false},
		{"rejected key", 401, PauseKeyRejected, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := make(chan string, 10)
			h := newHarness(t, func(c *Config) { c.OnPause = func(reason string, _ time.Time) { calls <- reason } })
			h.api.respondStatus(tt.status, ``)
			h.run()
			h.submit(detection(addrA))
			until := h.waitPaused(tt.reason).PausedUntil

			h.api.respondStatus(200, ``)
			h.restart(nil)
			if !tt.resumed {
				h.submit(detection(addrB))
				s := h.waitStatus("the second decision", func(s Status) bool { return s.Queued == 2 })
				wantEqual(t, "pause reason", s.PauseReason, tt.reason)
				wantEqual(t, "requests during the pause", len(h.api.reported()), 1)
				h.clock.set(until)
			}
			h.waitDrained()
			wantEqual(t, "calls of OnPause", len(calls), 1)
		})
	}
}

func TestRestart_RaisedLimitEndsQuotaPause(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.DailyLimit = 1 })
	h.run()
	h.submit(detection(addrA), detection(addrB))
	h.waitPaused(PauseQuotaExhausted)
	h.restart(func(c *Config) { c.DailyLimit = 2 })
	h.waitReports(addrA, addrB)
}

// TestRestart_LeaseAfterCrash reserves a report without settling it, which is
// what a process that dies during the request leaves behind.
func TestRestart_LeaseAfterCrash(t *testing.T) {
	h := newHarness(t, nil)
	h.submit(detection(addrA))
	h.record(t.Context(), <-h.blocks)
	res, _ := h.next()
	if res == nil {
		t.Fatal("no report was reserved")
	}
	h.restart(nil)
	h.submit(detection(addrB))
	h.waitReports(addrB)
	h.waitStatus("the leased report alone", func(s Status) bool { return s.Queued == 1 })
	wantEqual(t, "quota used", h.Status().QuotaUsed, 2)

	h.clock.set(testStart.Add(sendLease))
	h.waitReports(addrB, addrA)
}

func TestSend_FiltersApplyAgain(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Config)
		reason string
	}{
		{"whitelist", func(c *Config) { c.Whitelist = []netip.Prefix{netip.MustParsePrefix(addrA + "/32")} }, skipWhitelisted},
		{"scenario", func(c *Config) { c.ScenarioExclude = []string{"ssh"} }, skipScenario},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.submit(detection(addrA))
			h.record(t.Context(), <-h.blocks)
			before := skipCount(tt.reason)

			h.restart(tt.change)
			h.waitDrained()
			web := detection(addrB)
			web.Scenario = "crowdsecurity/http-probing"
			h.submit(web)
			h.waitReports(addrB)
			wantEqual(t, "skipped", skipCount(tt.reason), before+1)
			h.waitDrained()
			wantEqual(t, "quota used", h.Status().QuotaUsed, 1)
		})
	}
}

func TestSubmit_DroppedBlockIsDeliveredAgain(t *testing.T) {
	h := newHarness(t, nil)
	h.Submit(nil, testStart, true)
	for range blockBuffer - 1 {
		h.submit(detection(addrA))
	}
	before := skipCount(skipBufferFull)
	h.submit(detection(addrB))
	wantEqual(t, "dropped", skipCount(skipBufferFull), before+1)

	h.run()
	h.waitReports(addrA)
	h.waitDrained()
	h.Submit([]Decision{detection(addrA), detection(addrB)}, testStart, true)
	h.waitReports(addrA, addrB)
}

// TestSubmit_NeverBlocks submits far more than the buffer holds while nothing
// reads it.
func TestSubmit_NeverBlocks(t *testing.T) {
	h := newHarness(t, nil)
	decisions := make([]Decision, 150_000)
	for i := range decisions {
		decisions[i] = Decision{ID: int64(i), Origin: "CAPI", Scenario: "crowdsecurity/ssh-bf", Scope: "Ip", Type: "ban", Value: addrA, Duration: "4h"}
	}
	decisions[0] = detection(addrA)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 3 * blockBuffer {
			h.Submit(decisions, testStart, false)
		}
	}()
	select {
	case <-done:
	case <-time.After(waitLimit):
		t.Fatal("Submit blocked")
	}
}

func TestSubmit_AfterShutdown(t *testing.T) {
	h := newHarness(t, nil)
	h.run()
	h.stop()
	h.submit(detection(addrA))
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	h.submit(detection(addrA))
	wantEqual(t, "blocks", len(h.blocks), 0)
}

// blockingAPI makes the API hold every report until the returned function is
// called, and returns a channel that receives a value per held report.
func blockingAPI(t *testing.T, api *fakeAPI) (arrived chan struct{}, release func()) {
	t.Helper()
	arrived, released := make(chan struct{}, 10), make(chan struct{})
	release = sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	api.respond(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-released
	})
	return arrived, release
}

func TestSubmit_RecordedDuringRequest(t *testing.T) {
	h := newHarness(t, nil)
	arrived, release := blockingAPI(t, h.api)
	h.run()
	h.submit(detection(addrA))
	<-arrived
	h.submit(detection(addrB))
	h.waitStatus("the second decision", func(s Status) bool { return s.Queued == 2 })
	wantEqual(t, "requests at the same time", len(h.api.reported()), 1)
	release()
	h.waitReports(addrA, addrB)
}

func TestShutdown_DuringRequest(t *testing.T) {
	h := newHarness(t, nil)
	arrived, release := blockingAPI(t, h.api)
	h.run()
	h.submit(detection(addrA))
	<-arrived
	started := time.Now()
	h.stop()
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("shutdown took %s", took)
	}
	s := h.Status()
	wantEqual(t, "queued", s.Queued, 1)
	wantEqual(t, "quota used", s.QuotaUsed, 0)

	// The report is due at once, not after its lease.
	release()
	h.restart(nil)
	h.waitReports(addrA, addrA)
}

func TestShutdown_FullQueueIsFast(t *testing.T) {
	h := newHarness(t, nil)
	decisions := make([]Decision, maxQueue)
	for i := range decisions {
		decisions[i] = detection(fmt.Sprintf("203.0.%d.%d", i/256, i%256))
	}
	h.submit(decisions...)
	h.record(t.Context(), <-h.blocks)
	h.run()
	eventually(t, "the first report", func() bool { return len(h.api.reported()) > 0 })
	started := time.Now()
	h.stop()
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("shutdown took %s", took)
	}
	if queued := h.Status().Queued; queued == 0 {
		t.Error("the queue was drained before the shutdown")
	}
}

// TestStateError closes the database under the reporter, which makes every
// write fail.
func TestStateError(t *testing.T) {
	t.Run("before a report", func(t *testing.T) {
		h := newHarness(t, nil)
		h.submit(detection(addrA))
		h.record(t.Context(), <-h.blocks)
		if err := h.store.close(); err != nil {
			t.Fatal(err)
		}
		for i, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
			res, got := h.next()
			if res != nil {
				t.Fatal("a report was reserved without a database")
			}
			wantEqual(t, fmt.Sprintf("wait %d", i), got.Sub(h.clock.Now()), wait)
			h.clock.set(got)
		}
	})
	t.Run("after a report", func(t *testing.T) {
		h := newHarness(t, nil)
		h.submit(detection(addrA), detection(addrB))
		h.record(t.Context(), <-h.blocks)
		h.api.respond(func(http.ResponseWriter, *http.Request) { _ = h.store.close() })
		h.run()
		h.clock.sleepUntil(t, testStart.Add(time.Minute))
		h.clock.sleepUntil(t, testStart.Add(3*time.Minute))
		h.clock.sleepUntil(t, testStart.Add(7*time.Minute))
		h.stop()
		h.waitReports(addrA)
	})
}

// TestUnsavedOutcome checks that an outcome that could not be written is
// written before the next report is picked.
func TestUnsavedOutcome(t *testing.T) {
	h := newHarness(t, nil)
	h.submit(detection(addrA), detection(addrB))
	h.record(t.Context(), <-h.blocks)
	first, _ := h.next()
	working := h.store
	broken, err := openStore(t.TempDir() + "/broken.db")
	if err != nil {
		t.Fatal(err)
	}
	if err := broken.close(); err != nil {
		t.Fatal(err)
	}
	h.store = broken
	h.settle(*first, outcome{result: resultAccepted})
	if status := h.Status(); status.LastError == "" {
		t.Error("the status does not show the failed write")
	}

	h.store = working
	h.clock.set(testStart.Add(time.Hour))
	second, _ := h.next()
	if second == nil {
		t.Fatal("no report was reserved")
	}
	wantEqual(t, "next report", second.addr.String(), addrB)
	s := h.Status()
	wantEqual(t, "queued", s.Queued, 1)
	wantEqual(t, "last error", s.LastError, "")
	wantEqual(t, "last success", s.LastSuccess, testStart)
}

func TestUnreport(t *testing.T) {
	t.Run("without Run", func(t *testing.T) {
		h := newHarness(t, nil)
		h.submit(detection(addrA))
		h.record(t.Context(), <-h.blocks)
		got, err := h.Unreport(t.Context(), netip.MustParseAddr("::ffff:"+addrA))
		if err != nil {
			t.Fatal(err)
		}
		wantEqual(t, "result", got, UnreportResult{Withdrawn: true, Deleted: 2})
		wantEqual(t, "cleared", h.api.cleared, []string{addrA})
		wantEqual(t, "queued", h.Status().Queued, 0)
	})
	t.Run("waits for the report being sent", func(t *testing.T) {
		h := newHarness(t, nil)
		arrived, release := blockingAPI(t, h.api)
		h.run()
		h.submit(detection(addrA))
		<-arrived
		done := make(chan error, 1)
		go func() {
			_, err := h.Unreport(t.Context(), netip.MustParseAddr(addrA))
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatalf("Unreport returned %v before the report was sent", err)
		case <-time.After(50 * time.Millisecond):
		}
		release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		h.waitDrained()
		wantEqual(t, "cleared", h.api.cleared, []string{addrA})
	})
	t.Run("withdraws a reserved report", func(t *testing.T) {
		h := newHarness(t, nil)
		h.submit(detection(addrA))
		h.record(t.Context(), <-h.blocks)
		res, _ := h.next()
		if _, err := h.Unreport(t.Context(), netip.MustParseAddr(addrA)); err != nil {
			t.Fatal(err)
		}
		o := h.deliver(t.Context(), *res)
		wantEqual(t, "outcome", o, outcome{result: resultNotSent})
		h.settle(*res, o)
		wantEqual(t, "status", h.Status(), Status{QuotaLimit: 1000})
		wantEqual(t, "requests", len(h.api.reported()), 0)
	})
	t.Run("invalid address", func(t *testing.T) {
		h := newHarness(t, nil)
		if _, err := h.Unreport(t.Context(), netip.Addr{}); err == nil {
			t.Error("Unreport succeeded, want an error")
		}
	})
}

func TestConcurrentUse(t *testing.T) {
	h := newHarness(t, nil)
	h.run()
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Go(func() {
			for i := range 25 {
				addr := fmt.Sprintf("203.0.%d.%d", worker, i)
				h.submit(detection(addr))
				h.Status()
				if _, err := h.Unreport(t.Context(), netip.MustParseAddr(addr)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	h.waitDrained()
}

func TestDryRun(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.DryRun, c.APIKey, c.Path = true, "", "" })
	var logged strings.Builder
	h.dry.log = zerolog.New(&logged)
	h.run()
	h.Submit([]Decision{detection(addrA)}, testStart, true)
	h.waitStatus("the baseline", func(s Status) bool { return s.BaselineDone })
	second := detection(addrB)
	second.UUID = "second"
	h.Submit([]Decision{detection(addrA), detection(addrB), second}, testStart, true)
	eventually(t, "the blocks", func() bool { return len(h.blocks) == 0 })
	h.stop()

	wantEqual(t, "logged reports", strings.Count(logged.String(), "would report"), 1)
	for _, want := range []string{addrB, `"22,18"`, "SSH, Brute-Force", "scenario: ssh-bf"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log lacks %q: %s", want, logged.String())
		}
	}
	wantEqual(t, "status", h.Status(), Status{DryRun: true, QuotaLimit: 1000, BaselineDone: true})
	wantEqual(t, "requests", len(h.api.reported()), 0)
	if _, err := h.Unreport(t.Context(), netip.MustParseAddr(addrB)); err == nil {
		t.Error("Unreport succeeded in a dry run")
	}
}

func TestLogs_NeverContainKey(t *testing.T) {
	h := newHarness(t, nil)
	var logged strings.Builder
	h.log = zerolog.New(&logged)
	h.api.respondStatus(401, `{"errors":[{"detail":"The key `+testKey+` is wrong."}]}`)
	h.run()
	h.submit(detection(addrA))
	s := h.waitPaused(PauseKeyRejected)
	h.stop()
	if !strings.Contains(logged.String(), "[redacted]") || strings.Contains(logged.String(), testKey) {
		t.Errorf("log = %s", logged.String())
	}
	wantEqual(t, "last error", s.LastError, "HTTP 401: The key [redacted] is wrong.")
}

func TestMetrics_Lint(t *testing.T) {
	registerMetrics()
	problems, err := testutil.GatherAndLint(prometheus.DefaultGatherer)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Errorf("%s: %s", p.Metric, p.Text)
	}
}
