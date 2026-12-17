package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/bouncer"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

func TestReviewGateLateFeed(t *testing.T) {
	var n atomic.Int32
	start := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gateReconciles(ctx, func(func()) {}, func() (int, error) { return int(n.Load()), nil }, 25*time.Millisecond, func() { close(start) }, zerolog.Nop())
	n.Store(1)
	select {
	case <-start:
		t.Error("gate opened from a post-startup claim without sync")
	case <-time.After(200 * time.Millisecond):
	}
}

func reviewLocalEnv(t *testing.T, dir string) *testutil.FakeUnifiServer {
	t.Helper()
	for _, key := range []string{"UNIFI_USERNAME_FILE", "UNIFI_PASSWORD_FILE", "UNIFI_API_KEY_FILE", "CROWDSEC_LAPI_KEY_FILE", "ZONE_PAIRS_FILE", "EGRESS_ZONE_PAIRS_FILE", "CLOUDFLARE_ZONE_PAIRS_FILE", "UNIFI_CA_CERT", "CROWDSEC_LAPI_CA_CERT", "UNIFI_USERNAME", "UNIFI_PASSWORD", "BLOCK_WHITELIST"} {
		t.Setenv(key, "")
	}
	c := testutil.NewFakeUnifiServer()
	t.Cleanup(c.Close)
	c.AddSite("default", "id1", "Default")
	c.AddSite("branch", "id2", "Branch")
	t.Setenv("UNIFI_URL", c.URL())
	t.Setenv("UNIFI_API_KEY", c.APIKey())
	t.Setenv("UNIFI_VERIFY_TLS", "false")
	t.Setenv("CROWDSEC_LAPI_KEY", "mock")
	t.Setenv("DATA_DIR", dir)
	t.Setenv("FIREWALL_MODE", "legacy")
	t.Setenv("LOG_LEVEL", "error")
	t.Setenv("UNIFI_SITES", "default")
	t.Setenv("UNIFI_SITES_AUTO", "false")
	t.Setenv("DRY_RUN", "false")
	return c
}

func TestReviewDryRunForward(t *testing.T) {
	d := newFakeDaemon(t, 200, bouncer.ControlResponse{IP: "198.51.100.7", Sites: 1, ExpiresAt: reviewExpiration()})
	reviewLocalEnv(t, d.dataDir)
	s, err := storage.NewBboltStore(d.dataDir, zerolog.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t.Setenv("DRY_RUN", "true")
	cmd := reconcileCmd()
	cmd.SetArgs(nil)
	_ = cmd.RunE(cmd, nil)
	if err = runManualBan("198.51.100.7", time.Hour); err == nil {
		t.Fatal("dry ban handoff accepted")
	}
	if err = runManualUnban("198.51.100.7"); err == nil {
		t.Fatal("dry unban handoff accepted")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.requests {
		if r.method != "GET" {
			t.Fatalf("dry run forwarded %s %s", r.method, r.path)
		}
	}
	if len(d.requests) > 1 {
		t.Errorf("dry-run sent %s %s, err=%v", d.requests[0].method, d.requests[0].path, err)
	}
}

func TestReviewAutoSites(t *testing.T) {
	c := reviewLocalEnv(t, t.TempDir())
	t.Setenv("UNIFI_SITES_AUTO", "true")
	t.Setenv("UNIFI_SITES_EXCLUDE", "default")
	err := runManualBan("198.51.100.7", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	branch := false
	for _, req := range c.Requests() {
		if req.Method == "POST" || req.Method == "PUT" {
			t.Log(req.Method, req.Path)
			if strings.Contains(req.Path, "/default/") {
				t.Error("change on excluded site")
			}
			if strings.Contains(req.Path, "/branch/") {
				branch = true
			}
		}
	}
	if !branch {
		t.Error("no change on included site")
	}
}

func TestReviewIPv6Disabled(t *testing.T) {
	dir := t.TempDir()
	c := reviewLocalEnv(t, dir)
	t.Setenv("FIREWALL_ENABLE_IPV6", "false")
	if err := runManualBan("2001:db8::7", time.Hour); err == nil || !strings.Contains(err.Error(), "IPv6") {
		t.Fatalf("disabled IPv6 result %v", err)
	}
	if len(c.Requests()) > 0 {
		t.Fatal("contacted controller for disabled family")
	}
}

func reviewExpiration() *time.Time { expires := time.Now().Add(time.Hour); return &expires }

func TestSnapshotFallbackRequiresPriorCompletion(t *testing.T) {
	s := testutil.NewMockStore()
	if err := s.BanPut("198.51.100.1", storage.BanEntry{}); err != nil {
		t.Fatal(err)
	}
	first := snapshotFallback(s)
	if err := s.SaveCheckpoint(storage.StartupKey, storage.Checkpoint{At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if n, _ := first(); n != 0 {
		t.Fatal("partial startup became eligible")
	}
	second := snapshotFallback(s)
	if n, _ := second(); n != 1 {
		t.Fatal("completed restart not eligible")
	}
	if err := s.SaveCheckpoint(storage.StartupKey, storage.Checkpoint{}); err != nil {
		t.Fatal(err)
	}
	if n, _ := second(); n != 0 {
		t.Fatal("fallback during a new snapshot")
	}
}

func TestMigrationStoreWritesBeforeListing(t *testing.T) {
	s := testutil.NewMockStore()
	m := &migrationStore{Store: s}
	if err := m.BanPutMany(map[string]storage.BanEntry{"198.51.100.1": {ExpiresAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	bans, err := m.BanList()
	if err != nil || len(bans) != 1 || s.Calls("BanList") != 1 {
		t.Fatalf("bans=%v err=%v list calls=%d", bans, err, s.Calls("BanList"))
	}
}

func TestPreviewReadOnly(t *testing.T) {
	dir := t.TempDir()
	c := reviewLocalEnv(t, dir)
	c.AddGroup("default", "g1", "crowdsec-block-v4-0", "address-group", []string{"198.51.100.2"})
	cmd := reconcileCmd()
	cmd.SetArgs([]string{"--dry-run"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, r := range c.Requests() {
		if r.Method != "GET" && r.Method != "HEAD" {
			t.Fatalf("preview sent %s %s", r.Method, r.Path)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("preview wrote files %v, %v", entries, err)
	}
}

func TestDaemonMixedSiteLifecycle(t *testing.T) {
	dir := t.TempDir()
	c := reviewLocalEnv(t, dir)
	addZones := func() {
		c.AddZone("id2", "ext", "External")
		c.AddZone("id2", "lan", "Internal")
		c.AddZone("id2", "dmz", "Dmz")
	}
	addZones()
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"new":[],"deleted":[]}`)
	}))
	defer lapi.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HEALTH_ADDR", ln.Addr().String())
	_ = ln.Close()
	for k, v := range map[string]string{"CROWDSEC_LAPI_URL": lapi.URL, "FIREWALL_MODE": "auto", "UNIFI_SITES": "default,branch", "ZONE_PAIRS": "branch/External->Internal", "METRICS_ENABLED": "false", "LAPI_METRICS_PUSH_INTERVAL": "0s", "FIREWALL_API_SHARD_DELAY": "0s", "FIREWALL_RECONCILE_ON_START": "true", "CLOUDFLARE_WHITELIST_ENABLED": "false", "BLOCKLIST_URLS": "", "WEBHOOK_URL": "", "ABUSEIPDB_URL": ""} {
		t.Setenv(k, v)
	}
	for run := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		signals := make(chan os.Signal, 1)
		done := make(chan error, 1)
		go func() { done <- serveDaemon(ctx, signals) }()
		wait := func(what string, ok func() bool) {
			t.Helper()
			for !ok() {
				select {
				case err := <-done:
					cancel()
					t.Fatalf("daemon stopped awaiting %s: %v", what, err)
				case <-ctx.Done():
					cancel()
					t.Fatalf("timeout awaiting %s", what)
				case <-time.After(25 * time.Millisecond):
				}
			}
		}
		wait("startup", func() bool {
			var state bouncer.SyncStatus
			return callControl(ctx, dir, "GET", bouncer.SyncStatusPath, nil, &state) == nil && state.StartupSynced
		})
		if run == 0 {
			if err := runManualBan("198.51.100.9", time.Hour); err != nil {
				cancel()
				t.Fatal(err)
			}
			t.Setenv("ZONE_PAIRS", "branch/External->Dmz")
			signals <- os.Interrupt
			wait("zone reload", func() bool {
				return strings.Contains(string(c.LastBody("POST", "/proxy/network/integration/v1/sites/id2/firewall/policies")), "dmz")
			})
		} else {
			wait("recovery", func() bool {
				return len(c.RequestsMatching("POST", "/proxy/network/api/s/default/rest/firewallgroup")) > 0 && len(c.RequestsMatching("POST", "/proxy/network/integration/v1/sites/id2/firewall/policies")) > 0
			})
		}
		var report bouncer.StatusReport
		if err := callControl(ctx, dir, "GET", bouncer.StatusPath+"?ip=198.51.100.9", nil, &report); err != nil || len(report.Matches) != 1 || len(report.Matches[0].Sites) != 2 {
			cancel()
			t.Fatalf("status %+v, %v", report, err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if run == 0 {
			c.Reset()
			c.AddSite("default", "id1", "Default")
			c.AddSite("branch", "id2", "Branch")
			addZones()
		}
	}
}

func TestStartupMigrationReusesDecodedBans(t *testing.T) {
	s := testutil.NewMockStore()
	if err := s.BanPut("198.51.100.9/32", storage.BanEntry{ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	m := &migrationStore{Store: s}
	cfg := &config.Config{}
	if err := convertLegacyData(m, cfg, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	if _, err := banstate.CanonicalizeHostPrefixes(m); err != nil {
		t.Fatal(err)
	}
	if err := dropUnbannable(m, cfg, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	if e, err := s.BanGet("198.51.100.9"); err != nil || e == nil || len(e.Claims) != 1 || s.Calls("BanList") != 1 {
		t.Fatalf("migrated %+v, err %v, scans %d", e, err, s.Calls("BanList"))
	}
}

func TestStatusQueryLimitsAndOfflineOutput(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.NewBboltStore(dir, zerolog.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Add(-time.Minute)
	if err := store.BanPut("2001:db8::1", storage.BanEntry{
		IPv6:       true,
		RecordedAt: past.Add(-time.Hour),
		ExpiresAt:  past,
		Claims:     map[string]time.Time{"manual": past},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	if err := showStatus(dir, "2001:db8::1", 0, false); err == nil {
		t.Fatal("expected limit=0 error")
	}
	if err := showStatus(dir, "2001:db8::1", bouncer.MaxHistory+1, false); err == nil {
		t.Fatal("expected limit>MaxHistory error")
	}
	if err := showStatus(dir, "2001:db8::1", 10, false); err != nil {
		t.Fatalf("offline status ip failed: %v", err)
	}
	if err := showStatus(dir, "", 50, true); err != nil {
		t.Fatalf("offline status --json failed: %v", err)
	}
}
