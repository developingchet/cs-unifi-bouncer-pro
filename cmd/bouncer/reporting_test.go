package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/abuseipdb"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/webhook"
	"github.com/rs/zerolog"
)

// fakeAbuseIPDB records the requests it gets, as "METHOD /path address".
type fakeAbuseIPDB struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
	status   int
}

func newFakeAbuseIPDB(t *testing.T) *fakeAbuseIPDB {
	t.Helper()
	api := &fakeAbuseIPDB{status: http.StatusOK}
	api.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		addr := r.Form.Get("ip") + r.Form.Get("ipAddress")
		api.mu.Lock()
		defer api.mu.Unlock()
		api.requests = append(api.requests, r.Method+" "+r.URL.Path+" "+addr)
		w.WriteHeader(api.status)
		_, _ = w.Write([]byte(`{"data":{"numReportsDeleted":1}}`))
	}))
	t.Cleanup(api.Close)
	previous := abuseIPDBBaseURL
	abuseIPDBBaseURL = api.URL
	t.Cleanup(func() { abuseIPDBBaseURL = previous })
	return api
}

func (a *fakeAbuseIPDB) received() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.requests)
}

func (a *fakeAbuseIPDB) answer(status int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status = status
}

func TestDaemonReportsNewDetections(t *testing.T) {
	dir := t.TempDir()
	reviewLocalEnv(t, dir)
	api := newFakeAbuseIPDB(t)
	// The first pull lists a ban from before reporting was turned on, the
	// second adds a detection, a community ban and a whitelisted detection.
	const row = `{"id":%d,"origin":%q,"scenario":"crowdsecurity/ssh-bf","scope":"Ip","type":"ban","value":%q,"duration":"4h"}`
	old := fmt.Sprintf(row, 1, "crowdsec", "203.0.113.1")
	added := strings.Join([]string{fmt.Sprintf(row, 2, "crowdsec", "203.0.113.2"), fmt.Sprintf(row, 3, "CAPI", "203.0.113.3"),
		fmt.Sprintf(row, 4, "crowdsec", "198.51.100.40")}, ",")
	var polls atomic.Int32
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		list := ""
		if r.URL.Query().Get("startup") == "true" {
			list = old
		} else if polls.Add(1) == 1 {
			list = added
		}
		fmt.Fprintf(w, `{"new":[%s],"deleted":[]}`, list)
	}))
	defer lapi.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HEALTH_ADDR", ln.Addr().String())
	_ = ln.Close()
	for k, v := range map[string]string{
		"CROWDSEC_LAPI_URL": lapi.URL, "CROWDSEC_POLL_INTERVAL": "50ms", "METRICS_ENABLED": "false",
		"LAPI_METRICS_PUSH_INTERVAL": "0s", "FIREWALL_API_SHARD_DELAY": "0s", "CLOUDFLARE_WHITELIST_ENABLED": "false",
		"BLOCKLIST_URLS": "", "WEBHOOK_URL": "", "ABUSEIPDB_REPORT_ENABLED": "true", "ABUSEIPDB_API_KEY": "report-key",
		"ABUSEIPDB_REPORT_WHITELIST": "198.51.100.40", "ABUSEIPDB_REPORT_DAILY_LIMIT": "50",
	} {
		t.Setenv(k, v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveDaemon(ctx, make(chan os.Signal, 1)) }()

	var status abuseipdb.Status
	for status.LastSuccess.IsZero() {
		select {
		case err := <-done:
			t.Fatalf("daemon stopped: %v", err)
		case <-ctx.Done():
			t.Fatalf("nothing was reported; requests %v", api.received())
		case <-time.After(25 * time.Millisecond):
			if daemonRunning(dir) {
				status, _ = readReportStatus(ctx, dir)
			}
		}
	}
	if status.QuotaUsed != 1 || status.QuotaLimit != 50 || !status.BaselineDone {
		t.Errorf("status = %+v", status)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := reporterConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	reported := netip.MustParseAddr("203.0.113.2")
	if result, err := unreport(ctx, dir, true, rc, reported); err != nil || result.Deleted != 1 || result.Withdrawn {
		t.Errorf("unreport through the daemon = %+v, %v", result, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	stopped, err := readReportStatus(t.Context(), dir)
	if err != nil || stopped.QuotaUsed != 1 || !stopped.LastSuccess.Equal(status.LastSuccess) {
		t.Errorf("status of the stopped daemon = %+v, %v", stopped, err)
	}
	if result, err := unreport(t.Context(), dir, true, rc, reported); err != nil || result.Deleted != 1 {
		t.Errorf("unreport after the daemon stopped = %+v, %v", result, err)
	}
	want := []string{"POST /report 203.0.113.2", "DELETE /clear-address 203.0.113.2", "DELETE /clear-address 203.0.113.2"}
	if got := api.received(); !slices.Equal(got, want) {
		t.Errorf("AbuseIPDB requests = %q, want %q", got, want)
	}
}

func TestUnreportWithoutDatabase(t *testing.T) {
	api := newFakeAbuseIPDB(t)
	dir := t.TempDir()
	rc := abuseipdb.Config{Path: filepath.Join(dir, reportDatabase), APIKey: "key", BaseURL: api.URL}
	result, err := unreport(t.Context(), dir, false, rc, netip.MustParseAddr("203.0.113.9"))
	if err != nil || result.Deleted != 1 {
		t.Fatalf("unreport = %+v, %v", result, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("unreport created %v", entries)
	}
}

func TestReportStatusWithoutDatabase(t *testing.T) {
	_, err := readReportStatus(t.Context(), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "has not run yet") {
		t.Fatalf("err = %v", err)
	}
}

// An unusable report database must not keep the daemon from blocking.
func TestOpenReporterUnusableDatabase(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, reportDatabase), bytes.Repeat([]byte("x"), 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := newWebhookReceiver(t)
	n := webhook.New(rec.srv.URL, nil, zerolog.Nop())
	cfg := &config.Config{DataDir: dir, AbuseIPDBReportEnabled: true, AbuseIPDBAPIKey: "key", AbuseIPDBReportDailyLimit: 10}
	deliver(t, n, func() {
		reporter, err := openReporter(cfg, n, zerolog.Nop())
		if reporter != nil || err != nil {
			t.Fatalf("openReporter = %v, %v; want reporting off without an error", reporter, err)
		}
	})
	got := rec.received()
	if len(got) != 1 || got[0].Event != webhook.EventReportingPaused || got[0].Detail.(map[string]any)["reason"] != pauseDatabaseError {
		t.Errorf("events = %+v", got)
	}
}

func TestReportingPausedEvents(t *testing.T) {
	rec := newWebhookReceiver(t)
	n := webhook.New(rec.srv.URL, nil, zerolog.Nop())
	until := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	deliver(t, n, func() {
		fireReportingPaused(n, abuseipdb.PauseQuotaExhausted, until)
		fireReportingPaused(n, abuseipdb.PauseQuotaExhausted, until)
		fireReportingPaused(n, abuseipdb.PauseAPIUnavailable, until)
		fireReportingPaused(n, abuseipdb.PauseKeyRejected, until)
	})
	var reasons []string
	for _, event := range rec.received() {
		detail := event.Detail.(map[string]any)
		reasons = append(reasons, detail["reason"].(string))
		if detail["until"] != "2026-12-23T00:00:00Z" {
			t.Errorf("until = %v", detail["until"])
		}
	}
	if want := []string{abuseipdb.PauseQuotaExhausted, abuseipdb.PauseKeyRejected}; !slices.Equal(reasons, want) {
		t.Errorf("reasons = %v, want %v", reasons, want)
	}
}

func TestProbeAbuseIPDB(t *testing.T) {
	api := newFakeAbuseIPDB(t)
	rc := abuseipdb.Config{APIKey: "key", BaseURL: api.URL}
	for status, want := range map[int]string{
		http.StatusOK: "PASS", http.StatusUnauthorized: "FAIL", http.StatusTooManyRequests: "PASS", http.StatusBadGateway: "WARN",
	} {
		api.answer(status)
		if got := probeAbuseIPDB(t.Context(), rc); got.status != want {
			t.Errorf("HTTP %d: %+v, want %s", status, got, want)
		}
	}
	if got := probeAbuseIPDB(t.Context(), abuseipdb.Config{}); got.status != "WARN" {
		t.Errorf("no key: %+v, want WARN", got)
	}
}

func TestPrintReportStatus(t *testing.T) {
	until := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		status abuseipdb.Status
		want   string
	}{
		{"active", abuseipdb.Status{BaselineDone: true}, "active"},
		{"new", abuseipdb.Status{}, "waiting for the first CrowdSec decisions"},
		{"dry run", abuseipdb.Status{DryRun: true}, "dry run"},
		{"paused", abuseipdb.Status{BaselineDone: true, PauseReason: "quota_exhausted", PausedUntil: until},
			"paused: quota_exhausted until 2026-12-23T00:00:00Z"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := printReportStatus(&out, tt.status, false); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Errorf("output = %q, want %q", out.String(), tt.want)
			}
		})
	}
	var out bytes.Buffer
	if err := printReportStatus(&out, tests[3].status, true); err != nil || !json.Valid(out.Bytes()) {
		t.Errorf("JSON output = %q, %v", out.String(), err)
	}
}
