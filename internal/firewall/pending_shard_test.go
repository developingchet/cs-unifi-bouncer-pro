package firewall

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

func applyBan(t *testing.T, m Manager, ip string) {
	t.Helper()
	if err := m.ApplyBan(context.Background(), testSite, ip, false); err != nil {
		t.Fatal(err)
	}
}

func liftBan(t *testing.T, m Manager, ip string) {
	t.Helper()
	if err := m.ApplyUnban(context.Background(), testSite, ip, false); err != nil {
		t.Fatal(err)
	}
}

func ensuredManager(t *testing.T, cfg ManagerConfig) (*managerImpl, *testutil.MockController, *testutil.MockStore) {
	t.Helper()
	m, ctrl, store := newTestManager(t, cfg)
	if err := m.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatal(err)
	}
	return m.(*managerImpl), ctrl, store
}

func TestBanLiftedBeforeTheFirstWriteLeavesNothingToSync(t *testing.T) {
	m, ctrl, store := ensuredManager(t, defaultManagerConfig())
	applyBan(t, m, testBan)
	liftBan(t, m, testBan)

	if err := m.SyncDirty(context.Background(), []string{testSite}); err != nil {
		t.Fatal(err)
	}
	sm := m.v4Mgrs[testSite]
	if n := sm.countDirty(); n != 0 || len(sm.fam.Shards) != 0 {
		t.Errorf("dirty = %d, shards = %d, want none", n, len(sm.fam.Shards))
	}
	if got := ctrl.Calls("CreateFirewallGroup"); got != 0 {
		t.Errorf("CreateFirewallGroup calls = %d, want 0", got)
	}
	checkpoints, err := store.Checkpoints()
	if err != nil {
		t.Fatal(err)
	}
	if _, written := checkpoints["write:"+testSite]; written {
		t.Error("a write checkpoint was saved although nothing was written")
	}
}

func TestEmptyPendingTailDoesNotStopPruning(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.GroupCapacityV4 = 1
	m, ctrl, _ := ensuredManager(t, cfg)
	applyBan(t, m, testBan)
	if err := m.SyncDirty(context.Background(), []string{testSite}); err != nil {
		t.Fatal(err)
	}
	applyBan(t, m, "198.51.100.2") // overflows into a new shard
	liftBan(t, m, "198.51.100.2")
	liftBan(t, m, testBan)

	reconcileOnce(t, m)
	groups, err := ctrl.ListFirewallGroups(context.Background(), testSite)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := ctrl.ListFirewallRules(context.Background(), testSite)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 0 || len(rules) != 0 {
		t.Errorf("groups = %v, rules = %v, want none without bans", groups, rules)
	}
}

// TestCreatedButNeverFilledShardIsDeleted covers a shard whose object was
// created, whose member write failed, and whose bans were then lifted.
func TestCreatedButNeverFilledShardIsDeleted(t *testing.T) {
	ctx := context.Background()
	m, ctrl, store := ensuredManager(t, defaultManagerConfig())
	applyBan(t, m, testBan)
	ctrl.SetError("UpdateFirewallGroup", errors.New("timeout"))
	if err := m.SyncDirty(ctx, []string{testSite}); err == nil {
		t.Fatal("SyncDirty succeeded although the member write failed")
	}
	liftBan(t, m, testBan)

	if err := m.SyncDirty(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	groups, err := ctrl.ListFirewallGroups(ctx, testSite)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.ListGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 0 || len(records) != 0 || m.v4Mgrs[testSite].countDirty() != 0 {
		t.Errorf("groups = %v, records = %v, dirty = %d, want nothing left", groups, records, m.v4Mgrs[testSite].countDirty())
	}
}

func TestCreateBackoffDoesNotGrowWhileTheControllerIsUnavailable(t *testing.T) {
	outages := map[string]error{
		"connection refused": &url.Error{Op: "Post", URL: "https://unifi.test", Err: errors.New("connection refused")},
		"restarting console": &controller.ErrHTTPStatus{Code: 502, Body: "Bad Gateway"},
		"starting network":   &controller.ErrNotFound{},
		"rate limited":       &controller.ErrRateLimit{RetryAfter: time.Millisecond},
	}
	for name, outage := range outages {
		t.Run(name, func(t *testing.T) {
			sm := NewShardManager(testSite, false, 10, managerTestNamer(t), testutil.NewMockController(),
				testutil.NewMockStore(), zerolog.Nop(), 0, false, "zone")
			shard := &Shard{Name: "crowdsec-block-v4-0", Family: "v4", IPs: NewIPSet()}
			for range 8 {
				sm.recordCreateFailure(shard, 1, outage)
			}
			if wait := time.Until(shard.createRetryAt); wait > createBackoffBase {
				t.Errorf("next create in %s after an outage, want at most %s", wait, createBackoffBase)
			}
			// The outage must not count toward the backoff of a refusal either.
			sm.recordCreateFailure(shard, 1, &controller.ErrBadRequest{Body: "invalid"})
			if wait := time.Until(shard.createRetryAt); wait > createBackoffBase {
				t.Errorf("next create in %s after the first refusal, want at most %s", wait, createBackoffBase)
			}
		})
	}
}

// TestProbeWhileACreateWaits: a pass whose only shard waits for its next create
// attempt sends nothing, so a read has to tell whether the controller is back.
func TestProbeWhileACreateWaits(t *testing.T) {
	for _, tt := range []struct {
		name     string
		ping     error
		wantOpen bool
	}{
		{"controller answers", nil, false},
		{"controller unreachable", errors.New("connection refused"), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, ctrl, _ := ensuredManager(t, defaultManagerConfig())
			applyBan(t, m, testBan)
			ctrl.SetError("CreateFirewallGroup", &controller.ErrBadRequest{Body: "invalid"})
			if err := m.SyncDirty(context.Background(), []string{testSite}); err == nil {
				t.Fatal("SyncDirty succeeded although the create was refused")
			}
			startHalfOpenProbe(m)
			ctrl.ResetCalls()
			if tt.ping != nil {
				ctrl.SetError("Ping", tt.ping)
			}

			if err := m.SyncDirty(context.Background(), []string{testSite}); !errors.Is(err, ErrSyncDeferred) {
				t.Errorf("SyncDirty = %v, want the waiting shard reported", err)
			}
			if got := ctrl.Calls("Ping"); got != 1 {
				t.Errorf("Ping calls = %d, want 1", got)
			}
			if got := ctrl.Calls("CreateFirewallGroup"); got != 0 {
				t.Errorf("CreateFirewallGroup calls = %d during the backoff, want 0", got)
			}
			if m.cb.isOpen() != tt.wantOpen || m.cb.isHalfOpen() {
				t.Errorf("breaker state = %v, want open = %v", m.cb.state, tt.wantOpen)
			}
		})
	}
}
