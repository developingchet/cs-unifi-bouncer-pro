package bouncer

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/abuseipdb"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
)

// submission is one Submit call.
type submission struct {
	decisions []abuseipdb.Decision
	at        time.Time
	snapshot  bool
}

type recordingReporter struct {
	calls []submission
	ended []submission
}

func (r *recordingReporter) Submit(decisions []abuseipdb.Decision, at time.Time, snapshot bool) {
	r.calls = append(r.calls, submission{decisions, at, snapshot})
}

func (r *recordingReporter) Ended(decisions []abuseipdb.Decision, at time.Time) {
	r.ended = append(r.ended, submission{decisions: decisions, at: at})
}

func (r *recordingReporter) values(call int) string {
	var values []string
	for _, d := range r.calls[call].decisions {
		values = append(values, d.Value)
	}
	return strings.Join(values, " ")
}

func listedDecision(id int64, origin, value string) *decision.Decision {
	kind, scope, scenario, duration := "ban", "Ip", "crowdsecurity/ssh-bf", "4h"
	return &decision.Decision{ID: id, UUID: "u" + value, Origin: &origin, Type: &kind, Scope: &scope,
		Scenario: &scenario, Value: &value, Duration: &duration}
}

// Reporting is independent of what is blocked, so it also sees decisions the
// firewall filter drops, and only the first block is a snapshot.
func TestStreamSubmitsLocalDecisionsForReporting(t *testing.T) {
	b := newTestBouncer(t, &config.Config{
		UnifiSites: []string{"default"}, BanTTL: time.Hour, CrowdSecOrigins: []string{"CAPI"},
	})
	var jobs []SyncJob
	b.handler = collectJobs(&jobs)
	reporter := &recordingReporter{}
	b.Reporter = reporter

	stream := make(chan decisionBlock)
	runErr := make(chan error, 1)
	done := make(chan error, 1)
	go func() { done <- b.consumeStream(context.Background(), stream, runErr) }()
	at := time.Now()
	stream <- decisionBlock{&decision.StreamResponse{New: []*decision.Decision{
		listedDecision(1, "crowdsec", "203.0.113.1"),
		listedDecision(2, "CAPI", "203.0.113.2"),
		nil,
		listedDecision(3, "cscli", "203.0.113.3"),
	}}, at}
	stream <- decisionBlock{&decision.StreamResponse{
		New:     []*decision.Decision{listedDecision(4, "crowdsec", "203.0.113.4")},
		Deleted: []*decision.Decision{listedDecision(1, "crowdsec", "203.0.113.1"), listedDecision(2, "CAPI", "203.0.113.2")},
	}, at.Add(time.Minute)}
	runErr <- errors.New("lapi gone")
	<-done

	if len(reporter.calls) != 2 {
		t.Fatalf("%d submissions, want 2", len(reporter.calls))
	}
	if got := reporter.values(0); got != "203.0.113.1 203.0.113.3" || !reporter.calls[0].snapshot || !reporter.calls[0].at.Equal(at) {
		t.Errorf("first submission = %q %+v, want the local decisions as a snapshot", got, reporter.calls[0])
	}
	if got := reporter.values(1); got != "203.0.113.4" || reporter.calls[1].snapshot {
		t.Errorf("second submission = %q %+v, want only the new decision", got, reporter.calls[1])
	}
	if len(reporter.ended) != 1 || len(reporter.ended[0].decisions) != 1 || reporter.ended[0].decisions[0].ID != 1 ||
		!reporter.ended[0].at.Equal(at.Add(time.Minute)) {
		t.Errorf("ended decisions = %+v, want the local one of the second block", reporter.ended)
	}
	want := abuseipdb.Decision{ID: 1, UUID: "u203.0.113.1", Origin: "crowdsec", Scenario: "crowdsecurity/ssh-bf",
		Scope: "Ip", Type: "ban", Value: "203.0.113.1", Duration: "4h"}
	if got := reporter.calls[0].decisions[0]; got != want {
		t.Errorf("decision = %+v, want %+v", got, want)
	}
}

func TestResyncSubmitsSnapshotForReporting(t *testing.T) {
	b, _, _ := newResyncBouncer(t, resyncDecisions, http.StatusOK)
	reporter := &recordingReporter{}
	b.Reporter = reporter
	if err := b.resync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(reporter.calls) != 1 || !reporter.calls[0].snapshot || len(reporter.calls[0].decisions) != 3 {
		t.Fatalf("submissions = %+v, want one snapshot of 3 decisions", reporter.calls)
	}
}

func TestFailedResyncSubmitsNothing(t *testing.T) {
	b, _, _ := newResyncBouncer(t, "", http.StatusInternalServerError)
	reporter := &recordingReporter{}
	b.Reporter = reporter
	if err := b.resync(context.Background()); err == nil {
		t.Fatal("resync succeeded without a decision list")
	}
	if len(reporter.calls) != 0 {
		t.Fatalf("submissions = %+v, want none", reporter.calls)
	}
}

type fakeReports struct {
	addr netip.Addr
	err  error
}

func (f *fakeReports) Status() abuseipdb.Status { return abuseipdb.Status{QuotaLimit: 1000, Queued: 3} }

func (f *fakeReports) Unreport(_ context.Context, addr netip.Addr) (abuseipdb.UnreportResult, error) {
	f.addr = addr
	return abuseipdb.UnreportResult{Withdrawn: true, Deleted: 2}, f.err
}

func TestReportEndpoints(t *testing.T) {
	f := newControlFixture(t)
	if w := f.call(ReportStatusPath, "", callOpts{method: http.MethodGet}); w.Code != http.StatusNotFound {
		t.Errorf("status without reporting = %d, want 404", w.Code)
	}
	reports := &fakeReports{}
	var actions ReportActions = reports
	f.control.reports.Store(&actions)

	w := f.call(ReportStatusPath, "", callOpts{method: http.MethodGet})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"queued":3`) {
		t.Errorf("status = %d %s", w.Code, w.Body)
	}
	w = f.call(ControlUnreportPath, `{"ip":"203.0.113.9"}`, callOpts{})
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"withdrawn":true,"deleted":2}` {
		t.Errorf("unreport = %d %s", w.Code, w.Body)
	}
	if reports.addr != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("unreported %s", reports.addr)
	}
	for _, ip := range []string{"203.0.113.0/24", "fe80::1%eth0", "host", ""} {
		if w := f.call(ControlUnreportPath, `{"ip":"`+ip+`"}`, callOpts{}); w.Code != http.StatusBadRequest {
			t.Errorf("unreport of %q = %d, want 400", ip, w.Code)
		}
	}
	if w := f.call(ControlUnreportPath, `{"ip":"203.0.113.9"}`, callOpts{token: "wrong"}); w.Code != http.StatusForbidden {
		t.Errorf("unreport with a wrong token = %d, want 403", w.Code)
	}
	if w := f.call(ControlUnreportPath, `{"ip":"203.0.113.9"}`, callOpts{remote: "192.0.2.1:40000"}); w.Code != http.StatusForbidden {
		t.Errorf("unreport from another host = %d, want 403", w.Code)
	}
	reports.err = errors.New("AbuseIPDB is unavailable")
	if w := f.call(ControlUnreportPath, `{"ip":"203.0.113.9"}`, callOpts{}); w.Code != http.StatusInternalServerError {
		t.Errorf("failed unreport = %d, want 500", w.Code)
	}
}
