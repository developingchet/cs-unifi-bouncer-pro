package firewall

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

func TestReviewLostGroup(t *testing.T) {
	ctx := context.Background()
	sites := []string{testSite}
	mgr, ctrl, store := newTestManager(t, defaultManagerConfig())
	if err := mgr.EnsureInfrastructure(ctx, sites); err != nil {
		t.Fatal(err)
	}
	if err := testutil.PutBan(store, "198.51.100.1", time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Reconcile(ctx, sites); err != nil {
		t.Fatal(err)
	}
	group := v4Group(t, ctrl)
	rules, _ := ctrl.ListFirewallRules(ctx, testSite)
	for _, r := range rules {
		if err := ctrl.DeleteFirewallRule(ctx, testSite, r.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := ctrl.DeleteFirewallGroup(ctx, testSite, group.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Reconcile(ctx, sites); err != nil {
		t.Fatal(err)
	}
	replacement := v4Group(t, ctrl)
	rules, err := ctrl.ListFirewallRules(ctx, testSite)
	if err != nil || len(rules) != 1 || len(rules[0].SrcFirewallGroupIDs) != 1 || rules[0].SrcFirewallGroupIDs[0] != replacement.ID {
		t.Fatalf("lost coverage: %v %v", rules, err)
	}
}

func TestReviewBusyFlush(t *testing.T) {
	ctx := context.Background()
	sites := []string{testSite}
	mgr, ctrl, _ := newTestManager(t, defaultManagerConfig())
	if err := mgr.EnsureInfrastructure(ctx, sites); err != nil {
		t.Fatal(err)
	}
	m := mgr.(*managerImpl)
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	if err := m.ApplyBan(ctx, testSite, "198.51.100.1", false); err != nil {
		t.Fatal(err)
	}
	err := m.SyncDirty(ctx, sites)
	t.Logf("err=%v dirty=%d writes=%d", err, m.v4Mgrs[testSite].countDirty(), ctrl.Calls("UpdateFirewallGroup"))
	if !errors.Is(err, ErrSyncBusy) || !errors.Is(err, ErrSyncDeferred) {
		t.Errorf("SyncDirty during another sync = %v, want ErrSyncBusy, an ErrSyncDeferred", err)
	}
}

type hookKeys struct {
	storage.Store
	after func()
}

func (s hookKeys) BanKeys() (map[string]struct{}, error) {
	keys, err := s.Store.BanKeys()
	s.after()
	return keys, err
}

func TestReviewDiffLateChange(t *testing.T) {
	ctx := context.Background()
	sites := []string{testSite}
	mgr, _, store := newTestManager(t, defaultManagerConfig())
	if err := mgr.EnsureInfrastructure(ctx, sites); err != nil {
		t.Fatal(err)
	}
	m := mgr.(*managerImpl)
	sm := m.v4Mgrs[testSite]
	ip := "198.51.100.1"
	if err := testutil.PutBan(store, ip, time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	m.store = hookKeys{store, func() {
		if err := m.ApplyUnban(ctx, testSite, ip, false); err != nil {
			t.Fatal(err)
		}
		if err := store.BanDelete(ip); err != nil {
			t.Fatal(err)
		}
	}}
	_, _, errs := m.diffFamily(ctx, sm, map[string]struct{}{ip: {}})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if sm.Contains(ip) {
		t.Error("reconcile restored an already released ban")
	}
}

func TestReviewPruneTwo(t *testing.T) {
	f := newPruneFixture(t)
	ctx := context.Background()
	sites := []string{testSite}
	old := f.sm.fam.Shards[1].ID
	f.ctrl.beforeDeleteGroup = func() { f.banDuringPrune(t, "198.51.100.3"); f.banDuringPrune(t, "198.51.100.4") }
	_, err := f.mgr.Reconcile(ctx, sites)
	t.Log("reconcile", err, "refs", f.sm.GroupRefs(), "old", old)
	for _, ref := range f.sm.GroupRefs() {
		if ref.ID == old {
			t.Error("deleted shard still active")
		}
	}
	if err := f.mgr.SyncDirty(ctx, sites); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"198.51.100.3", "198.51.100.4"} {
		if !f.sm.Contains(ip) {
			t.Fatal("late ban lost", ip)
		}
	}
}

func TestReviewZoneFilterDrift(t *testing.T) {
	ctx := context.Background()
	c := testutil.NewMockController()
	s := newBboltStore(t)
	v4 := ensuredZoneV4Shard(t, c, s)
	z := NewZoneManager(ZoneConfig{ZonePairs: []config.ZonePair{{Src: "wan", Dst: "lan", DstPorts: []int{80}}}, Description: "test"}, zoneTestNamer(t), c, s, zerolog.Nop())
	if err := z.Bootstrap(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	if err := z.EnsurePolicies(ctx, testSite, v4, nil); err != nil {
		t.Fatal(err)
	}
	lists, _ := c.ListTrafficMatchingLists(ctx, testSite)
	for _, l := range lists {
		if l.Type == "PORTS" {
			l.Items[0].Value = "443"
			if err := c.UpdateTrafficMatchingList(ctx, testSite, l); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := z.EnsurePolicies(ctx, testSite, v4, nil); err != nil {
		t.Fatal(err)
	}
	policies, _ := c.ListZonePolicies(ctx, testSite)
	lists, _ = c.ListTrafficMatchingLists(ctx, testSite)
	for _, l := range lists {
		if l.ID == policies[0].DstPortTMLID {
			if l.Items[0].Value != "80" {
				t.Errorf("active port is %s, configured 80", l.Items[0].Value)
			}
			return
		}
	}
	t.Fatal("filter missing")
}

func TestReviewInitialPutFailure(t *testing.T) {
	ctx := context.Background()
	sites := []string{testSite}
	mgr, c, _ := newTestManager(t, defaultManagerConfig())
	if err := mgr.EnsureInfrastructure(ctx, sites); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ApplyBan(ctx, testSite, "198.51.100.1", false); err != nil {
		t.Fatal(err)
	}
	c.SetError("UpdateFirewallGroup", errors.New("write failed"))
	if err := mgr.SyncDirty(ctx, sites); err == nil {
		t.Fatal("expected failure")
	}
	state, err := metrics.ReadSyncState()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range state.Unsynced {
		if v.Site == testSite && v.Count > 0 {
			return
		}
	}
	t.Error("first PUT failed but no unsynced bans reported")
}

func TestReviewCachedWrongType(t *testing.T) {
	ctx := context.Background()
	c := testutil.NewMockController()
	s := testutil.NewMockStore()
	name := "crowdsec-block-v4-0"
	if err := s.SetGroup(cacheKey(testSite, name), storage.GroupRecord{Site: testSite, Index: 0, UnifiID: "original"}); err != nil {
		t.Fatal(err)
	}
	c.SetTMLs(testSite, []controller.TrafficMatchingList{{ID: "port-list", Name: name, Type: "PORTS", Items: []controller.TrafficMatchingListItem{{Type: "PORT_NUMBER", Value: "443"}}}})
	sm := NewShardManager(testSite, false, 100, zoneTestNamer(t), c, s, zerolog.Nop(), 0, false, "zone")
	if err := sm.EnsureShards(ctx); err == nil && sm.GroupIDAt(0) == "port-list" {
		t.Errorf("reused a PORTS list as an address shard, members=%v", shardMembers(sm))
	}
}

func TestReviewCollidingPolicies(t *testing.T) {
	ctx := context.Background()
	c := testutil.NewMockController()
	s := testutil.NewMockStore()
	v4 := ensuredZoneV4Shard(t, c, s)
	z := NewZoneManager(ZoneConfig{ZonePairs: []config.ZonePair{{Src: "wan-office", Dst: "lan"}, {Src: "wan", Dst: "office-lan"}}, Description: "test"}, zoneTestNamer(t), c, s, zerolog.Nop())
	if err := z.Bootstrap(ctx, []string{testSite}); err != nil {
		return
	}
	if err := z.EnsurePolicies(ctx, testSite, v4, nil); err != nil {
		return
	}
	policies, err := c.ListZonePolicies(ctx, testSite)
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 2 {
		t.Errorf("two different zone pairs produced %d policy objects", len(policies))
	}
}

func TestCorruptKeyStopsReconcileBeforePruning(t *testing.T) {
	for _, key := range []string{"bad", "198.51.100.1/24", "198.51.100.1/32", "2001:0db8::1"} {
		mgr, c, s := newTestManager(t, defaultManagerConfig())
		if err := s.BanPut(key, storage.BanEntry{}); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.Reconcile(context.Background(), []string{testSite}); err == nil {
			t.Fatalf("accepted %s", key)
		}
		if c.Calls("DeleteFirewallGroup") != 0 {
			t.Fatal("pruned on invalid key")
		}
	}
}

func TestPendingAfterActiveWriteFailure(t *testing.T) {
	ctx := context.Background()
	sites := []string{testSite}
	mgr, c, _ := newTestManager(t, defaultManagerConfig())
	if err := mgr.EnsureInfrastructure(ctx, sites); err != nil {
		t.Fatal(err)
	}
	for i, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		if err := mgr.ApplyBan(ctx, testSite, ip, false); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			c.SetError("UpdateFirewallGroup", errors.New("unavailable"))
			if err := mgr.SyncDirty(ctx, sites); err == nil {
				t.Fatal("missed write failure")
			}
			if got := mgr.(*managerImpl).Evidence(testSite, ip, false); got != "pending" {
				t.Fatal(got)
			}
		}
		if err := mgr.SyncDirty(ctx, sites); err != nil {
			t.Fatal(err)
		}
		if got := mgr.(*managerImpl).Evidence(testSite, ip, false); got != "acknowledged" {
			t.Fatal(got)
		}
	}
}

func TestZonePreviewAndFilterRecovery(t *testing.T) {
	for _, egress := range []bool{true, false} {
		ctx := context.Background()
		cfg := defaultManagerConfig()
		cfg.FirewallMode = "zone"
		pair := config.ZonePair{Src: "wan", Dst: "lan", Egress: egress}
		if egress {
			pair.DstPorts = []int{80}
		} else {
			pair.DstIPs = []string{"198.51.100.1"}
		}
		cfg.ZoneCfg.ZonePairs = []config.ZonePair{pair}
		mgr, c, s := newTestManager(t, cfg)
		sites := []string{testSite}
		if err := mgr.EnsureInfrastructure(ctx, sites); err != nil {
			t.Fatal(err)
		}
		if err := testutil.PutBan(s, "203.0.113.20", time.Time{}, false); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.Reconcile(ctx, sites); err != nil {
			t.Fatal(err)
		}
		lists, err := c.ListTrafficMatchingLists(ctx, testSite)
		if err != nil {
			t.Fatal(err)
		}
		var original string
		for _, l := range lists {
			if isFilterTMLName(l.Name) {
				original = l.ID
				if egress {
					l.Items[0].Value = "443"
				} else {
					l.Items[0].Value = "198.51.100.2"
				}
				if err := c.UpdateTrafficMatchingList(ctx, testSite, l); err != nil {
					t.Fatal(err)
				}
			}
		}
		before := c.Calls("CreateTrafficMatchingList")
		cfg.DryRun = true
		preview := NewManager(cfg, c, s, managerTestNamer(t), zerolog.Nop())
		result, err := Preview(ctx, preview, sites)
		if err != nil || len(result) != 1 || len(result[0].Replace) != 1 || c.Calls("CreateTrafficMatchingList") != before {
			t.Fatalf("plan %+v, %v", result, err)
		}
		if _, err := mgr.Reconcile(ctx, sites); err != nil {
			t.Fatal(err)
		}
		pols, err := c.ListZonePolicies(ctx, testSite)
		if err != nil || len(pols) != 1 || original == "" || pols[0].DstIPTMLID == original || pols[0].DstPortTMLID == original {
			t.Fatalf("stale filter %q, policies %+v, %v", original, pols, err)
		}
	}
}

func TestDrainRefusesReusedID(t *testing.T) {
	ctx := context.Background()
	mgr, c, s := newTestManager(t, defaultManagerConfig())
	if err := s.SetGroup(cacheKey(testSite, "crowdsec-block-v4-0"), storage.GroupRecord{Site: testSite, UnifiID: "g1"}); err != nil {
		t.Fatal(err)
	}
	c.SetGroups(testSite, []controller.FirewallGroup{{ID: "g1", Name: "other", GroupType: "port-group"}})
	if err := mgr.PrepareDrain(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Drain(ctx, []string{testSite}); err == nil || c.Calls("DeleteFirewallGroup") != 0 {
		t.Fatal("drain trusted stale ID")
	}
}
