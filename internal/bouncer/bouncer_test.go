package bouncer

import (
	"context"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/lapihttp"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
)

// newTestBouncer constructs a Bouncer using test doubles.
func newTestBouncer(t *testing.T, cfg *config.Config) *Bouncer {
	t.Helper()
	store := testutil.NewMockStore()
	ctrl := testutil.NewMockController()
	fwMgr := &mockFirewallManager{}
	b, err := New(cfg, ctrl, store, fwMgr, banstate.New(store, fwMgr, cfg.UnifiSites, cfg.DryRun), nopRecorder{}, zerolog.Nop())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

func TestNewMetricsServer_BoundsConnections(t *testing.T) {
	srv := newMetricsServer("127.0.0.1:0")
	for name, got := range map[string]time.Duration{
		"ReadHeaderTimeout": srv.ReadHeaderTimeout,
		"ReadTimeout":       srv.ReadTimeout,
		"WriteTimeout":      srv.WriteTimeout,
		"IdleTimeout":       srv.IdleTimeout,
	} {
		if got <= 0 {
			t.Errorf("%s = %v, want a positive timeout", name, got)
		}
	}
}

func TestBouncer_New_RateLimiterNilWhenDisabled(t *testing.T) {
	cfg := &config.Config{
		UnifiSites:           []string{"default"},
		BanTTL:               24 * time.Hour,
		CrowdSecLAPIURL:      "http://localhost:8080",
		CrowdSecLAPIKey:      "test-key",
		CrowdSecPollInterval: 30 * time.Second,
		DecisionRateLimit:    0,
	}
	b := newTestBouncer(t, cfg)
	if b.limiter != nil {
		t.Error("expected nil limiter when DecisionRateLimit=0")
	}
}

func TestBouncer_New_RateLimiterCreatedWhenEnabled(t *testing.T) {
	cfg := &config.Config{
		UnifiSites:           []string{"default"},
		BanTTL:               24 * time.Hour,
		CrowdSecLAPIURL:      "http://localhost:8080",
		CrowdSecLAPIKey:      "test-key",
		CrowdSecPollInterval: 30 * time.Second,
		DecisionRateLimit:    100,
		DecisionBurstSize:    10,
	}
	b := newTestBouncer(t, cfg)
	if b.limiter == nil {
		t.Error("expected non-nil limiter when DecisionRateLimit=100")
	}
}

// TestBouncer_ExpiresAt_Zero verifies that a zero duration returns a zero Time.
func TestBouncer_ExpiresAt_Zero(t *testing.T) {
	ts := expiresAt(0)
	if !ts.IsZero() {
		t.Errorf("expiresAt(0) should return zero time, got %v", ts)
	}
}

// TestBouncer_ExpiresAt_NonZero verifies that a positive duration returns a
// future time approximately offset from now.
func TestBouncer_ExpiresAt_NonZero(t *testing.T) {
	before := time.Now()
	ts := expiresAt(1 * time.Hour)
	after := time.Now()
	if ts.Before(before.Add(time.Hour)) || ts.After(after.Add(time.Hour+time.Second)) {
		t.Errorf("expiresAt(1h) = %v; expected approximately now+1h", ts)
	}
}

func TestBouncer_InFlightGauge_IncDec(t *testing.T) {
	ctx := context.Background()
	cfg := &config.Config{
		UnifiSites:           []string{"default"},
		BanTTL:               24 * time.Hour,
		CrowdSecLAPIURL:      "http://localhost:8080",
		CrowdSecLAPIKey:      "test-key",
		CrowdSecPollInterval: 30 * time.Second,
	}
	store := testutil.NewMockStore()
	ctrl := testutil.NewMockController()
	fwMgr := &mockFirewallManager{}
	b, err := New(cfg, ctrl, store, fwMgr, banstate.New(store, fwMgr, cfg.UnifiSites, cfg.DryRun), nopRecorder{}, zerolog.Nop())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	before := promtest.ToFloat64(metrics.DecisionsInFlight)
	var during float64
	inner := b.handler
	b.handler = func(ctx context.Context, jobs []SyncJob) []error {
		during = promtest.ToFloat64(metrics.DecisionsInFlight)
		return inner(ctx, jobs)
	}
	b.runJobs(ctx, []SyncJob{
		{Action: "ban", Source: "crowdsec:id:1", IP: "10.0.0.99", ExpiresAt: time.Now().Add(time.Hour)},
		{Action: "ban", Source: "crowdsec:id:2", IP: "10.0.0.98", ExpiresAt: time.Now().Add(time.Hour)},
	})
	if during != before+2 {
		t.Errorf("decisions_in_flight during the batch = %v, want %v", during, before+2)
	}
	if after := promtest.ToFloat64(metrics.DecisionsInFlight); after != before {
		t.Errorf("decisions_in_flight after the batch = %v, want %v", after, before)
	}
}

// collectJobs returns a JobHandler that appends every job it is given to jobs.
func collectJobs(jobs *[]SyncJob) JobHandler {
	return func(_ context.Context, batch []SyncJob) []error {
		*jobs = append(*jobs, batch...)
		return make([]error, len(batch))
	}
}

func TestBouncer_SkipsDecisionsWithoutIdentity(t *testing.T) {
	cfg := &config.Config{UnifiSites: []string{"default"}, BanTTL: time.Hour}
	b := newTestBouncer(t, cfg)
	var jobs []SyncJob
	b.handler = collectJobs(&jobs)
	action, scope, ip := "ban", "ip", "8.8.8.8"
	d := &decision.Decision{Type: &action, Scope: &scope, Value: &ip}
	b.handleDecisionBlock(context.Background(), &decision.StreamResponse{New: []*decision.Decision{d}, Deleted: []*decision.Decision{d}}, "stream", time.Now())
	if len(jobs) != 0 {
		t.Fatalf("anonymous decisions reached handler: %+v", jobs)
	}
}

// The stream reports a deleted ban with type "ban". Its deletion must still
// release the claim when the address has since been whitelisted.
func TestBouncer_DeletionOfWhitelistedBanReachesHandler(t *testing.T) {
	cfg := &config.Config{UnifiSites: []string{"default"}, BanTTL: time.Hour, BlockWhitelist: []string{"203.0.113.0/24"}}
	b := newTestBouncer(t, cfg)
	var jobs []SyncJob
	b.handler = collectJobs(&jobs)
	action, scope, ip, origin := "ban", "ip", "203.0.113.7", "cscli"
	id := int64(42)
	d := &decision.Decision{ID: id, Type: &action, Scope: &scope, Value: &ip, Origin: &origin}
	b.handleDecisionBlock(context.Background(), &decision.StreamResponse{New: []*decision.Decision{d}, Deleted: []*decision.Decision{d}}, "stream", time.Now())
	if len(jobs) != 1 || jobs[0].Action != "delete" || jobs[0].IP != ip || jobs[0].Source != "crowdsec:id:42" {
		t.Fatalf("jobs = %+v, want one delete for %s", jobs, ip)
	}
}

func TestBouncer_NewDecisionOfDeleteTypeIsNotBanned(t *testing.T) {
	cfg := &config.Config{UnifiSites: []string{"default"}, BanTTL: time.Hour, BlockWhitelist: []string{"203.0.113.0/24"}}
	b := newTestBouncer(t, cfg)
	var jobs []SyncJob
	b.handler = collectJobs(&jobs)
	action, scope, origin := "delete", "ip", "cscli"
	for i, ip := range []string{"198.51.100.9", "203.0.113.7", "10.0.0.5"} {
		value := ip
		d := &decision.Decision{ID: int64(i + 1), Type: &action, Scope: &scope, Value: &value, Origin: &origin}
		b.handleDecisionBlock(context.Background(), &decision.StreamResponse{New: []*decision.Decision{d}}, "stream", time.Now())
	}
	if len(jobs) != 0 {
		t.Fatalf("non-ban decisions in the new list reached the handler: %+v", jobs)
	}
}

func TestUserAgentVersionPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"v1.2.3": "crowdsec-unifi-bouncer/v1.2.3",
		"1.2.3":  "crowdsec-unifi-bouncer/v1.2.3",
		"dev":    "crowdsec-unifi-bouncer/vdev",
	} {
		if got := lapihttp.UserAgent(in); got != want {
			t.Errorf("UserAgent(%q) = %q, want %q", in, got, want)
		}
	}
}
