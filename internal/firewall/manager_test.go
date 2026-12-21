package firewall

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

// defaultManagerConfig returns a ManagerConfig suitable for most manager tests.
func defaultManagerConfig() ManagerConfig {
	return ManagerConfig{
		FirewallMode:    "legacy",
		EnableIPv6:      false,
		GroupCapacityV4: 5,
		GroupCapacityV6: 5,
		DryRun:          false,
		LegacyCfg: LegacyConfig{
			RuleIndexStartV4: 22000,
			RuleIndexStartV6: 27000,
			RulesetV4:        "WAN_IN",
			RulesetV6:        "WANv6_IN",
			BlockAction:      "drop",
			Description:      "test",
		},
		ZoneCfg: ZoneConfig{
			Description: "test",
		},
	}
}

// newTestManager builds a Manager with a MockController and MockStore.
func newTestManager(t *testing.T, cfg ManagerConfig) (Manager, *testutil.MockController, *testutil.MockStore) {
	t.Helper()
	ctrl := testutil.NewMockController()
	store := testutil.NewMockStore()
	namer := managerTestNamer(t)
	mgr := NewManager(cfg, ctrl, store, namer, zerolog.Nop())
	return mgr, ctrl, store
}

func TestDrainRetainsFailedPolicyAndGroup(t *testing.T) {
	ctx := context.Background()
	mgr, ctrl, store := newTestManager(t, defaultManagerConfig())
	groupName := "crowdsec-block-v4-0"
	ruleName := "crowdsec-drop-v4-0"
	ctrl.SetGroups(testSite, []controller.FirewallGroup{{ID: "group-1", Name: groupName, GroupType: "address-group", GroupMembers: []string{"198.51.100.10"}}})
	ctrl.SetRules(testSite, []controller.FirewallRule{{ID: "rule-1", Name: ruleName}})
	if err := store.SetGroup(cacheKey(testSite, groupName), storage.GroupRecord{UnifiID: "group-1", Site: testSite, Members: []string{"198.51.100.10"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPolicy(cacheKey(testSite, ruleName), storage.PolicyRecord{UnifiID: "rule-1", Site: testSite, Mode: "legacy"}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.PrepareDrain(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	ctrl.SetError("DeleteFirewallRule", errors.New("controller unavailable"))
	if err := mgr.Drain(ctx, []string{testSite}); err == nil {
		t.Fatal("expected drain failure")
	}
	if got := ctrl.Calls("DeleteFirewallGroup"); got != 0 {
		t.Fatalf("deleted %d groups while a rule still references them", got)
	}
	if rec, _ := store.GetPolicy(cacheKey(testSite, ruleName)); rec == nil {
		t.Fatal("failed policy lost from storage")
	}
	groups, err := store.ListGroups()
	if err != nil || len(groups) != 1 {
		t.Fatalf("group lost from storage after failed drain: %+v, %v", groups, err)
	}
	if err := mgr.Drain(ctx, []string{testSite}); err != nil {
		t.Fatalf("retry drain: %v", err)
	}
	if rec, _ := store.GetPolicy(cacheKey(testSite, ruleName)); rec != nil {
		t.Fatal("deleted policy remains in storage")
	}
	groups, err = store.ListGroups()
	if err != nil || len(groups) != 0 {
		t.Fatalf("deleted group remains in storage: %+v, %v", groups, err)
	}
}

func TestDrainDeletesGroupFromPreviousMode(t *testing.T) {
	ctx := context.Background()
	mgr, ctrl, _ := newTestManager(t, defaultManagerConfig())
	impl := mgr.(*managerImpl)
	impl.siteMode[testSite] = "zone"
	ctrl.SetGroups(testSite, []controller.FirewallGroup{{ID: "legacy-group", Name: "crowdsec-block-v4-0", GroupType: "address-group"}})
	// The real client reports a delete of an unknown ID as success, so the
	// legacy group must be found by listing rather than by a failed TML delete.
	objects, err := impl.listShardObjectIDs(ctx, testSite)
	if err != nil {
		t.Fatalf("listShardObjectIDs: %v", err)
	}
	if err := impl.deleteDrainGroup(ctx, testSite, "legacy-group", objects); err != nil {
		t.Fatalf("delete prior-mode group: %v", err)
	}
	groups, err := ctrl.ListFirewallGroups(ctx, testSite)
	if err != nil || len(groups) != 0 {
		t.Fatalf("legacy group remains: %+v, %v", groups, err)
	}
}

func TestPrepareDrainDoesNotCreateObjects(t *testing.T) {
	ctx := context.Background()
	cfg := defaultManagerConfig()
	cfg.DryRun = true
	mgr, ctrl, _ := newTestManager(t, cfg)
	ctrl.SetGroups(testSite, []controller.FirewallGroup{{ID: "group-1", Name: "crowdsec-block-v4-0", GroupType: "address-group", GroupMembers: []string{"198.51.100.10"}}})
	if err := mgr.PrepareDrain(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Drain(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"CreateFirewallRule", "CreateFirewallGroup", "DeleteFirewallRule", "DeleteFirewallGroup"} {
		if got := ctrl.Calls(method); got != 0 {
			t.Errorf("%s called %d times during preview", method, got)
		}
	}
}

func TestOrphanCleanupKeepsUnownedReferences(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"legacy", "zone"} {
		t.Run(mode, func(t *testing.T) {
			mgr, ctrl, _ := newTestManager(t, defaultManagerConfig())
			groupID := "orphan-group"
			if mode == "legacy" {
				ctrl.SetRules(testSite, []controller.FirewallRule{
					{ID: "managed", Name: "crowdsec-drop-v4-0", Action: "drop", Description: "test", SrcFirewallGroupIDs: []string{groupID}},
					{ID: "user", Name: "custom-rule", Action: "drop", Description: "custom", SrcFirewallGroupIDs: []string{groupID}},
				})
			} else {
				ctrl.SetPolicies(testSite, []controller.ZonePolicy{
					{ID: "managed", Name: "crowdsec-policy-wan-lan-v4-0", Action: "BLOCK", Description: "test", TrafficMatchingListIDs: []string{groupID}},
					{ID: "user", Name: "custom-policy", Action: "BLOCK", Description: "custom", TrafficMatchingListIDs: []string{groupID}},
				})
			}
			mgr.(*managerImpl).deleteOrphanedReferencingObjects(ctx, testSite, mode, groupID)
			if mode == "legacy" {
				rules, err := ctrl.ListFirewallRules(ctx, testSite)
				if err != nil || len(rules) != 1 || rules[0].ID != "user" {
					t.Fatalf("orphan cleanup removed user rule: %+v, %v", rules, err)
				}
			} else {
				policies, err := ctrl.ListZonePolicies(ctx, testSite)
				if err != nil || len(policies) != 1 || policies[0].ID != "user" {
					t.Fatalf("orphan cleanup removed user policy: %+v, %v", policies, err)
				}
			}
		})
	}
}

func TestOrphanCleanupForgetsDeletedObjects(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"legacy", "zone"} {
		t.Run(mode, func(t *testing.T) {
			mgr, ctrl, store := newTestManager(t, defaultManagerConfig())
			impl := mgr.(*managerImpl)
			impl.siteMode[testSite] = mode
			groupID := "orphan-group"
			name := "crowdsec-drop-v4-0"
			if mode == "legacy" {
				ctrl.SetRules(testSite, []controller.FirewallRule{
					{ID: "managed", Name: name, Action: "drop", Description: "test", SrcFirewallGroupIDs: []string{groupID}},
				})
			} else {
				name = "crowdsec-policy-wan-lan-v4-0"
				ctrl.SetPolicies(testSite, []controller.ZonePolicy{
					{ID: "managed", Name: name, Action: "BLOCK", Description: "test", TrafficMatchingListIDs: []string{groupID}},
				})
			}
			// Another site's record under the same name must stay.
			if err := setCachedPolicy(store, "other", name, storage.PolicyRecord{UnifiID: "other-id", Site: "other", Mode: mode}); err != nil {
				t.Fatal(err)
			}
			if err := setCachedPolicy(store, testSite, name, storage.PolicyRecord{UnifiID: "managed", Site: testSite, Mode: mode}); err != nil {
				t.Fatal(err)
			}

			impl.deleteOrphanedReferencingObjects(ctx, testSite, mode, groupID)

			if rec, err := getCachedPolicy(store, testSite, name); err != nil || rec != nil {
				t.Fatalf("record of the deleted object kept: %+v, %v", rec, err)
			}
			if rec, err := getCachedPolicy(store, "other", name); err != nil || rec == nil {
				t.Fatalf("other site's record removed: %+v, %v", rec, err)
			}
			if mode == "legacy" {
				if err := impl.legacyMgr.DeleteRules(ctx, testSite, map[string]struct{}{groupID: {}}); err != nil {
					t.Fatalf("drain after the cleanup: %v", err)
				}
			}
		})
	}
}

// managerTestNamer returns a Namer using the default templates.
func managerTestNamer(t *testing.T) *Namer {
	t.Helper()
	n, err := NewNamer(
		"crowdsec-block-{{.Family}}-{{.Index}}",
		"crowdsec-drop-{{.Family}}-{{.Index}}",
		"crowdsec-policy-{{.SrcZone}}-{{.DstZone}}-{{.Family}}-{{.Index}}")

	if err != nil {
		t.Fatalf("NewNamer: %v", err)
	}
	return n
}

// TestEnsureInfrastructure_LegacyMode verifies that with lazy creation,
// EnsureInfrastructure does NOT create rules upfront. Rules are created
// only when shards are created (when IPs are added).
func TestEnsureInfrastructure_LegacyMode(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "legacy"

	mgr, ctrl, _ := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// With lazy creation, no rules are created at startup
	if got := ctrl.Calls("CreateFirewallRule"); got != 0 {
		t.Errorf("CreateFirewallRule calls: got %d, want 0 (lazy creation)", got)
	}
}

// TestEnsureInfrastructure_ZoneMode verifies that with lazy creation,
// EnsureInfrastructure does NOT create policies upfront. Policies are created
// only when shards are created (when IPs are added).
func TestEnsureInfrastructure_ZoneMode(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "zone"
	cfg.ZoneCfg.ZonePairs = []config.ZonePair{{Src: "wan", Dst: "lan"}}

	mgr, ctrl, _ := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// With lazy creation, no policies are created at startup
	if got := ctrl.Calls("CreateZonePolicy"); got != 0 {
		t.Errorf("CreateZonePolicy calls: got %d, want 0 (lazy creation)", got)
	}
}

// TestEnsureInfrastructure_AutoMode_Zone verifies that in auto mode, when the
// controller reports zone-based firewall support, lazy creation still applies
// (no policies created at startup, only when shards are needed).
func TestEnsureInfrastructure_AutoMode_Zone(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "auto"
	cfg.ZoneCfg.ZonePairs = []config.ZonePair{{Src: "wan", Dst: "lan"}}

	mgr, ctrl, _ := newTestManager(t, cfg)
	ctrl.SetHasFeature(testSite, controller.FeatureZoneBasedFirewall, true)

	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// With lazy creation, no policies are created at startup
	if got := ctrl.Calls("CreateZonePolicy"); got != 0 {
		t.Errorf("CreateZonePolicy calls: got %d, want 0 (lazy creation)", got)
	}
	if got := ctrl.Calls("CreateFirewallRule"); got != 0 {
		t.Errorf("CreateFirewallRule calls: got %d, want 0 (should use zone path)", got)
	}
}

// TestEnsureInfrastructure_AutoMode_Legacy verifies that in auto mode, when the
// controller reports no zone-based firewall support, lazy creation still applies
// (no rules created at startup, only when shards are needed).
func TestEnsureInfrastructure_AutoMode_Legacy(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "auto"

	mgr, ctrl, _ := newTestManager(t, cfg)
	ctrl.SetHasFeature(testSite, controller.FeatureZoneBasedFirewall, false)

	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// With lazy creation, no rules are created at startup
	if got := ctrl.Calls("CreateFirewallRule"); got != 0 {
		t.Errorf("CreateFirewallRule calls: got %d, want 0 (lazy creation)", got)
	}
}

// TestEnsureInfrastructure_AutoMode_FeatureError verifies that a failed feature
// probe stops startup instead of guessing legacy mode on a zone-based controller.
func TestEnsureInfrastructure_AutoMode_FeatureError(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "auto"

	mgr, ctrl, _ := newTestManager(t, cfg)
	ctrl.SetError("HasFeature", errTest("feature detection failed"))

	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err == nil {
		t.Fatal("EnsureInfrastructure: expected error when feature detection fails")
	}
	for _, method := range []string{"ListFirewallGroups", "ListTrafficMatchingLists", "CreateFirewallRule"} {
		if got := ctrl.Calls(method); got != 0 {
			t.Errorf("%s calls: got %d, want 0", method, got)
		}
	}
}

// TestApplyBan_DryRun verifies that when DryRun is enabled, no API mutation
// methods are called.
func TestApplyBan_DryRun(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.DryRun = true

	mgr, ctrl, _ := newTestManager(t, cfg)

	// DryRun returns early before touching any shard manager, so EnsureInfrastructure
	// is not required first.
	err := mgr.ApplyBan(context.Background(), testSite, "10.0.0.1", false)
	if err != nil {
		t.Fatalf("ApplyBan (dry-run): %v", err)
	}

	if got := ctrl.Calls("CreateFirewallGroup"); got != 0 {
		t.Errorf("CreateFirewallGroup calls: got %d, want 0 (dry-run)", got)
	}
	if got := ctrl.Calls("UpdateFirewallGroup"); got != 0 {
		t.Errorf("UpdateFirewallGroup calls: got %d, want 0 (dry-run)", got)
	}
}

// TestApplyBan_Basic verifies that applying a ban to a known site succeeds.
func TestApplyBan_Basic(t *testing.T) {
	cfg := defaultManagerConfig()

	mgr, ctrl, _ := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	if err := mgr.ApplyBan(context.Background(), testSite, "10.0.0.1", false); err != nil {
		t.Fatalf("ApplyBan: %v", err)
	}
	// With lazy creation, the group is created during SyncDirty (Pending→Active).
	if err := mgr.SyncDirty(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("SyncDirty: %v", err)
	}

	if got := ctrl.Calls("CreateFirewallGroup"); got < 1 {
		t.Errorf("CreateFirewallGroup calls: got %d, want >= 1", got)
	}
}

// TestApplyBan_UnknownSite verifies that banning on a site that has not been
// initialized returns an error.
func TestApplyBan_UnknownSite(t *testing.T) {
	cfg := defaultManagerConfig()
	mgr, _, _ := newTestManager(t, cfg)

	err := mgr.ApplyBan(context.Background(), "unknown-site", "10.0.0.1", false)
	if err == nil {
		t.Error("ApplyBan on unknown site: expected error, got nil")
	}
}

// TestApplyUnban_Basic verifies that unbanning after a ban succeeds.
func TestApplyUnban_Basic(t *testing.T) {
	cfg := defaultManagerConfig()

	mgr, _, _ := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	if err := mgr.ApplyBan(context.Background(), testSite, "10.0.0.1", false); err != nil {
		t.Fatalf("ApplyBan: %v", err)
	}

	if err := mgr.ApplyUnban(context.Background(), testSite, "10.0.0.1", false); err != nil {
		t.Fatalf("ApplyUnban: %v", err)
	}
}

// TestApplyUnban_UnknownSite verifies that unbanning on an unknown site is
// idempotent (no error, no panic).
func TestApplyUnban_UnknownSite(t *testing.T) {
	cfg := defaultManagerConfig()
	mgr, _, _ := newTestManager(t, cfg)

	err := mgr.ApplyUnban(context.Background(), "unknown-site", "10.0.0.1", false)
	if err != nil {
		t.Errorf("ApplyUnban on unknown site: expected nil, got %v", err)
	}
}

// TestReconcile_AddsMissing verifies that Reconcile adds an IP to the shard
// when the store has it but the shard does not (UpdateFirewallGroup is called).
// Also confirms no infrastructure-provisioning calls occur during the add phase
// (the activation callback, not the add loop, is responsible for rule/policy creation).
func TestReconcile_AddsMissing(t *testing.T) {
	cfg := defaultManagerConfig()

	mgr, ctrl, store := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// Put an IP in the ban list.
	if err := testutil.PutBan(store, "10.0.0.99", time.Time{}, false); err != nil {
		t.Fatalf("PutBan: %v", err)
	}

	result, err := mgr.Reconcile(context.Background(), []string{testSite})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if result.Added < 1 {
		t.Errorf("Reconcile.Added: got %d, want >= 1", result.Added)
	}
	// A clean reconcile must not report any errors.
	if len(result.Errors) != 0 {
		t.Errorf("Reconcile.Errors: got %v, want empty", result.Errors)
	}
	if got := ctrl.Calls("UpdateFirewallGroup"); got < 1 {
		t.Errorf("UpdateFirewallGroup calls: got %d, want >= 1 (flush after reconcile)", got)
	}
}

// TestReconcile_RemovesExtra verifies that Reconcile removes an IP from the
// shard when the shard has it but the store does not.
func TestReconcile_RemovesExtra(t *testing.T) {
	cfg := defaultManagerConfig()

	mgr, ctrl, _ := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// Put an IP directly into the shard (bypassing the store).
	mi := mgr.(*managerImpl)
	mi.mu.RLock()
	v4 := mi.v4Mgrs[testSite]
	mi.mu.RUnlock()

	if _, err := v4.Add(context.Background(), "10.0.0.99"); err != nil {
		t.Fatalf("direct shard Add: %v", err)
	}
	// Flush to create the shard Active in UniFi so Reconcile's sync can update it.
	if err := v4.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}

	// Store has no bans, so 10.0.0.99 is extra.
	result, err := mgr.Reconcile(context.Background(), []string{testSite})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if result.Removed < 1 {
		t.Errorf("Reconcile.Removed: got %d, want >= 1", result.Removed)
	}
	if got := ctrl.Calls("UpdateFirewallGroup"); got < 1 {
		t.Errorf("UpdateFirewallGroup calls: got %d, want >= 1 (flush after reconcile)", got)
	}
}

// TestIPv6Disabled verifies that when EnableIPv6 is false, no v6 shard manager
// is created (v6Mgrs stays empty for the site).
func TestIPv6Disabled(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.EnableIPv6 = false

	mgr, _, _ := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	mi := mgr.(*managerImpl)
	mi.mu.RLock()
	_, hasV6 := mi.v6Mgrs[testSite]
	mi.mu.RUnlock()

	if hasV6 {
		t.Error("v6Mgrs should be empty when EnableIPv6=false")
	}
}

// TestApplyBan_OverflowProvisionRule verifies that when ApplyBan causes a new
// shard to be created (capacity overflow), a firewall rule is provisioned for
// the new shard.
func TestApplyBan_OverflowProvisionRule(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "legacy"
	cfg.GroupCapacityV4 = 1 // capacity=1 so second IP forces new shard

	mgr, ctrl, _ := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// First IP creates Pending shard 0; flush to make it Active and fire rule creation.
	if err := mgr.ApplyBan(context.Background(), testSite, "10.0.0.1", false); err != nil {
		t.Fatalf("ApplyBan (first IP): %v", err)
	}
	if err := mgr.SyncDirty(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("SyncDirty (after first ban): %v", err)
	}

	rulesAfterFirst := ctrl.Calls("CreateFirewallRule")

	// Second IP overflows into shard 1; flush to make it Active → new rule must be created.
	if err := mgr.ApplyBan(context.Background(), testSite, "10.0.0.2", false); err != nil {
		t.Fatalf("ApplyBan (overflow IP): %v", err)
	}
	if err := mgr.SyncDirty(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("SyncDirty (after overflow ban): %v", err)
	}

	if got := ctrl.Calls("CreateFirewallRule"); got <= rulesAfterFirst {
		t.Errorf("CreateFirewallRule calls: got %d, want > %d (new shard needs a rule)", got, rulesAfterFirst)
	}
}

// TestSyncDirty_FlushesAllSites verifies that SyncDirty calls the API for each
// managed site with dirty shards and leaves clean shards untouched.
func TestSyncDirty_FlushesAllSites(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "legacy"

	mgr, ctrl, _ := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// Add an IP to make shard0 dirty.
	if err := mgr.ApplyBan(context.Background(), testSite, "10.0.0.1", false); err != nil {
		t.Fatalf("ApplyBan: %v", err)
	}

	updatesBefore := ctrl.Calls("UpdateFirewallGroup")

	if err := mgr.SyncDirty(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("SyncDirty: %v", err)
	}

	// Exactly one dirty shard should have been flushed.
	if got := ctrl.Calls("UpdateFirewallGroup") - updatesBefore; got != 1 {
		t.Errorf("UpdateFirewallGroup calls after SyncDirty = %d, want 1", got)
	}

	// Second SyncDirty: shard is now clean, no further API call.
	updatesBefore = ctrl.Calls("UpdateFirewallGroup")
	if err := mgr.SyncDirty(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("SyncDirty (second): %v", err)
	}
	if got := ctrl.Calls("UpdateFirewallGroup") - updatesBefore; got != 0 {
		t.Errorf("UpdateFirewallGroup calls on clean sync = %d, want 0", got)
	}
}

func TestSyncDirty_DoesNotDrainDonorBeforeTargetFlush(t *testing.T) {
	cfg := defaultManagerConfig()
	mgr, ctrl, store := newTestManager(t, cfg)
	ctrl.SetGroups(testSite, []controller.FirewallGroup{
		{ID: "group-0", Name: "crowdsec-block-v4-0", GroupType: "address-group", GroupMembers: []string{"1.1.1.1"}},
		{ID: "group-1", Name: "crowdsec-block-v4-1", GroupType: "address-group", GroupMembers: []string{"2.2.2.2"}},
	})
	for _, ip := range []string{"1.1.1.1", "2.2.2.2"} {
		if err := testutil.PutBan(store, ip, time.Time{}, false); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if err := mgr.EnsureInfrastructure(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	ctrl.SetError("UpdateFirewallGroup", errTest("target write failed"))
	if err := mgr.SyncDirty(ctx, []string{testSite}); err == nil {
		t.Fatal("expected target flush error")
	}
	if got := ctrl.Calls("DeleteFirewallGroup"); got != 0 {
		t.Fatalf("deleted %d donor groups before target flush", got)
	}
	ctrl.SetError("UpdateFirewallGroup", errTest("reconcile target write failed"))
	if _, err := mgr.Reconcile(ctx, []string{testSite}); err == nil {
		t.Fatal("expected reconcile flush error")
	}
	if got := ctrl.Calls("DeleteFirewallRule"); got != 0 {
		t.Fatalf("deleted %d donor rules while reconcile target write failed", got)
	}
	if err := mgr.SyncDirty(ctx, []string{testSite}); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if got := ctrl.Calls("DeleteFirewallGroup"); got != 1 {
		t.Fatalf("deleted %d donor groups after successful retry, want 1", got)
	}
}

func TestSyncDirty_RetriesFailedDonorPolicyDeletion(t *testing.T) {
	mgr, ctrl, store := newTestManager(t, defaultManagerConfig())
	ctrl.SetGroups(testSite, []controller.FirewallGroup{
		{ID: "group-0", Name: "crowdsec-block-v4-0", GroupType: "address-group", GroupMembers: []string{"1.1.1.1"}},
		{ID: "group-1", Name: "crowdsec-block-v4-1", GroupType: "address-group", GroupMembers: []string{"2.2.2.2"}},
	})
	for _, ip := range []string{"1.1.1.1", "2.2.2.2"} {
		if err := testutil.PutBan(store, ip, time.Time{}, false); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if err := mgr.EnsureInfrastructure(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	ctrl.SetError("DeleteFirewallRule", errTest("temporary rule deletion failure"))
	if err := mgr.SyncDirty(ctx, []string{testSite}); err == nil {
		t.Fatal("expected rule deletion error")
	}
	if got := ctrl.Calls("DeleteFirewallGroup"); got != 0 {
		t.Fatalf("deleted donor group while its rule remains: %d", got)
	}
	if err := mgr.SyncDirty(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	if got := ctrl.Calls("DeleteFirewallGroup"); got != 1 {
		t.Fatalf("donor group was not deleted after rule deletion retry: %d", got)
	}
}

func TestSyncDirty_HalfOpenBreakerRecoversWithNoDirtyShards(t *testing.T) {
	mgr, ctrl, _ := newTestManager(t, defaultManagerConfig())
	mi := mgr.(*managerImpl)
	mi.cb.mu.Lock()
	mi.cb.state = circuitOpen
	mi.cb.failures = mi.cb.threshold
	mi.cb.openedAt = time.Now().Add(-2 * mi.cb.resetAfter)
	mi.cb.mu.Unlock()
	if err := mgr.SyncDirty(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if mi.cb.state != circuitClosed || ctrl.Calls("Ping") != 1 {
		t.Fatalf("breaker state = %v, Ping calls = %d; want closed and 1", mi.cb.state, ctrl.Calls("Ping"))
	}
}

// TestReconcile_ActivationCallbackFires verifies that when reconcile causes a new
// shard to be created (capacity overflow during the add phase), infrastructure is
// provisioned via the activation callback (fired during flush), not from the add loop.
func TestReconcile_ActivationCallbackFires(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "legacy"
	cfg.GroupCapacityV4 = 1 // capacity=1 forces overflow on second IP

	mgr, ctrl, store := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// Two IPs: first fills shard 0, second triggers shard 1 (Pending).
	if err := testutil.PutBan(store, "10.0.0.1", time.Time{}, false); err != nil {
		t.Fatalf("PutBan: %v", err)
	}
	if err := testutil.PutBan(store, "10.0.0.2", time.Time{}, false); err != nil {
		t.Fatalf("PutBan: %v", err)
	}

	result, err := mgr.Reconcile(context.Background(), []string{testSite})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if result.Added < 2 {
		t.Errorf("Reconcile.Added: got %d, want >= 2", result.Added)
	}
	if len(result.Errors) != 0 {
		t.Errorf("Reconcile.Errors: got %v, want empty", result.Errors)
	}

	// Both shards flushed: shard 0 and shard 1 each trigger a CreateFirewallGroup
	// and a CreateFirewallRule (via the activation callback, not the add loop).
	if got := ctrl.Calls("CreateFirewallGroup"); got < 2 {
		t.Errorf("CreateFirewallGroup calls: got %d, want >= 2", got)
	}
	if got := ctrl.Calls("CreateFirewallRule"); got < 2 {
		t.Errorf("CreateFirewallRule calls: got %d, want >= 2 (activation callback must fire for both shards)", got)
	}
}

// TestReconcile_ContextCancellation verifies that when the context is already
// cancelled, reconcile returns promptly with a context error without iterating
// all IPs in the store.
func TestReconcile_ContextCancellation(t *testing.T) {
	cfg := defaultManagerConfig()

	mgr, _, store := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// Populate the store with many IPs.
	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		if err := testutil.PutBan(store, ip, time.Time{}, false); err != nil {
			t.Fatalf("PutBan: %v", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	result, err := mgr.Reconcile(ctx, []string{testSite})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Reconcile error = %v, want context.Canceled", err)
	}
	// At least one error must be a context cancellation.
	found := false
	for _, e := range result.Errors {
		if e == context.Canceled {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Reconcile.Errors: got %v, want context.Canceled among errors", result.Errors)
	}
}

// TestReconcile_FlushErrorSurfaced verifies that when a shard flush fails,
// the error is included in ReconcileResult.Errors so callers can detect it.
func TestReconcile_FlushErrorSurfaced(t *testing.T) {
	cfg := defaultManagerConfig()

	mgr, ctrl, store := newTestManager(t, cfg)
	if err := mgr.EnsureInfrastructure(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// Put an IP in the ban list so the shard becomes dirty.
	if err := testutil.PutBan(store, "10.0.0.99", time.Time{}, false); err != nil {
		t.Fatalf("PutBan: %v", err)
	}

	// Make the UpdateFirewallGroup call fail (called during the flush after adding).
	ctrl.SetError("UpdateFirewallGroup", errTest("simulated flush failure"))

	result, err := mgr.Reconcile(context.Background(), []string{testSite})
	if err == nil {
		t.Fatal("Reconcile must return the flush error")
	}
	if len(result.Errors) == 0 {
		t.Error("Reconcile.Errors: got empty, want flush error to be surfaced")
	}
}

func TestReconcile_RestoresMissingZonePolicy(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "zone"
	cfg.ZoneCfg.ZonePairs = []config.ZonePair{{Src: "wan", Dst: "lan"}}
	mgr, ctrl, store := newTestManager(t, cfg)
	ctrl.SetTMLs(testSite, []controller.TrafficMatchingList{{
		ID: "tml-3", Name: "crowdsec-block-v4-3", Type: "IPV4_ADDRESSES",
		Items: []controller.TrafficMatchingListItem{{Type: "IP_ADDRESS", Value: "1.2.3.4"}},
	}})
	if err := testutil.PutBan(store, "1.2.3.4", time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := mgr.EnsureInfrastructure(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	ctrl.SetPolicies(testSite, nil)
	if _, err := mgr.Reconcile(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	policies, err := ctrl.ListZonePolicies(ctx, testSite)
	if err != nil || len(policies) != 1 || policies[0].Name != "crowdsec-policy-wan-lan-v4-3" {
		t.Fatalf("reconciled policies = %+v, %v", policies, err)
	}
}

// TestReconcile_RestoresPoliciesDespiteFlushFailure verifies that one shard
// the controller refuses does not stop reconcile from restoring the block
// policies of every other shard.
func TestReconcile_RestoresPoliciesDespiteFlushFailure(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "zone"
	cfg.ZoneCfg.ZonePairs = []config.ZonePair{{Src: "wan", Dst: "lan"}}
	mgr, ctrl, store := newTestManager(t, cfg)
	ctrl.SetTMLs(testSite, []controller.TrafficMatchingList{{
		ID: "tml-3", Name: "crowdsec-block-v4-3", Type: "IPV4_ADDRESSES",
		Items: []controller.TrafficMatchingListItem{{Type: "IP_ADDRESS", Value: "1.2.3.4"}},
	}})
	if err := testutil.PutBan(store, "1.2.3.4", time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := mgr.EnsureInfrastructure(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	ctrl.SetPolicies(testSite, nil)
	if err := testutil.PutBan(store, "1.2.3.5", time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	ctrl.SetError("UpdateTrafficMatchingList", errTest("simulated flush failure"))

	if _, err := mgr.Reconcile(ctx, []string{testSite}); err == nil {
		t.Fatal("Reconcile must report the flush failure")
	}
	policies, err := ctrl.ListZonePolicies(ctx, testSite)
	if err != nil || len(policies) != 1 || policies[0].Name != "crowdsec-policy-wan-lan-v4-3" {
		t.Fatalf("policies after a failed flush = %+v, %v; want the v4-3 policy restored", policies, err)
	}
}

func TestReconcile_RemovesUntrackedSparseGroup(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "zone"
	cfg.ZoneCfg.ZonePairs = []config.ZonePair{{Src: "wan", Dst: "lan"}}
	mgr, ctrl, _ := newTestManager(t, cfg)
	ctrl.SetTMLs(testSite, []controller.TrafficMatchingList{{
		ID: "tml-9", Name: "crowdsec-block-v4-9", Type: "IPV4_ADDRESSES",
		Items: []controller.TrafficMatchingListItem{{Type: "IP_ADDRESS", Value: "1.2.3.4"}},
	}})
	ctx := context.Background()
	if err := mgr.EnsureInfrastructure(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	result, err := mgr.Reconcile(ctx, []string{testSite})
	if err != nil || result.Removed != 1 {
		t.Fatalf("Reconcile = %+v, %v", result, err)
	}
	tmls, err := ctrl.ListTrafficMatchingLists(ctx, testSite)
	if err != nil || len(tmls) != 0 {
		t.Fatalf("orphaned group remains: %+v, %v", tmls, err)
	}
}

// --- helpers ----------------------------------------------------------------

// errTest is a simple error type for injection.
type errTest string

func (e errTest) Error() string { return string(e) }

// TestDryRunNoWrites verifies that when DryRun=true, no write operations
// are sent to the controller. Uses a PanicController that panics on any
// write method call to ensure the gates are working.
func TestDryRunNoWrites(t *testing.T) {
	cfg := defaultManagerConfig()
	cfg.DryRun = true
	cfg.FirewallMode = "legacy"

	ctrl := NewPanicController()
	store := testutil.NewMockStore()
	namer := managerTestNamer(t)
	mgr := NewManager(cfg, ctrl, store, namer, zerolog.Nop())

	ctx := context.Background()

	// EnsureInfrastructure should NOT panic (dry run gates all writes)
	if err := mgr.EnsureInfrastructure(ctx, []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}

	// Populate bbolt with a fake ban entry so reconcile has something to do
	if err := testutil.PutBan(store, "203.0.113.42", time.Now().Add(1*time.Hour), false); err != nil {
		t.Fatalf("PutBan: %v", err)
	}

	// Reconcile should NOT panic (dry run gates all writes)
	result, err := mgr.Reconcile(ctx, []string{testSite})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if result == nil {
		t.Fatal("Reconcile returned nil result")
	}

	// ApplyBan should NOT panic (dry run gates writes)
	if err := mgr.ApplyBan(ctx, testSite, "198.51.100.1", false); err != nil {
		t.Fatalf("ApplyBan: %v", err)
	}

	// ApplyUnban should NOT panic (dry run gates writes)
	if err := mgr.ApplyUnban(ctx, testSite, "203.0.113.42", false); err != nil {
		t.Fatalf("ApplyUnban: %v", err)
	}

	// Verify that bbolt was never written to in dry run
	bans, err := store.BanList()
	if err != nil {
		t.Fatalf("BanList: %v", err)
	}
	// Should still only have the one entry we manually added (ApplyBan/ApplyUnban didn't write)
	if len(bans) != 1 {
		t.Errorf("BanList had %d entries, want 1 (only the pre-existing one)", len(bans))
	}
}

// PanicController implements controller.Controller and panics
// on any write method to verify that DryRun gates are preventing writes.
type PanicController struct{}

func NewPanicController() *PanicController {
	return &PanicController{}
}

func (pc *PanicController) ListFirewallGroups(ctx context.Context, site string) ([]controller.FirewallGroup, error) {
	return []controller.FirewallGroup{}, nil
}

func (pc *PanicController) CreateFirewallGroup(ctx context.Context, site string, g controller.FirewallGroup) (controller.FirewallGroup, error) {
	panic("DryRun gate failed: CreateFirewallGroup called")
}

func (pc *PanicController) UpdateFirewallGroup(ctx context.Context, site string, g controller.FirewallGroup) error {
	panic("DryRun gate failed: UpdateFirewallGroup called")
}

func (pc *PanicController) DeleteFirewallGroup(ctx context.Context, site string, id string) error {
	panic("DryRun gate failed: DeleteFirewallGroup called")
}

func (pc *PanicController) ListFirewallRules(ctx context.Context, site string) ([]controller.FirewallRule, error) {
	return []controller.FirewallRule{}, nil
}

func (pc *PanicController) CreateFirewallRule(ctx context.Context, site string, r controller.FirewallRule) (controller.FirewallRule, error) {
	panic("DryRun gate failed: CreateFirewallRule called")
}

func (pc *PanicController) UpdateFirewallRule(ctx context.Context, site string, r controller.FirewallRule) error {
	panic("DryRun gate failed: UpdateFirewallRule called")
}

func (pc *PanicController) DeleteFirewallRule(ctx context.Context, site string, id string) error {
	panic("DryRun gate failed: DeleteFirewallRule called")
}

func (pc *PanicController) ListZonePolicies(ctx context.Context, site string) ([]controller.ZonePolicy, error) {
	return []controller.ZonePolicy{}, nil
}

func (pc *PanicController) CreateZonePolicy(ctx context.Context, site string, p controller.ZonePolicy) (controller.ZonePolicy, error) {
	panic("DryRun gate failed: CreateZonePolicy called")
}

func (pc *PanicController) UpdateZonePolicy(ctx context.Context, site string, p controller.ZonePolicy) error {
	panic("DryRun gate failed: UpdateZonePolicy called")
}

func (pc *PanicController) DeleteZonePolicy(ctx context.Context, site string, id string) error {
	panic("DryRun gate failed: DeleteZonePolicy called")
}

func (pc *PanicController) GetZoneID(ctx context.Context, siteID, zoneName string) (string, error) {
	return zoneName, nil
}

func (pc *PanicController) GetSiteID(ctx context.Context, siteName string) (string, error) {
	return siteName, nil
}

func (pc *PanicController) DiscoverZones(ctx context.Context, site string) ([]controller.Zone, error) {
	return nil, nil
}

func (pc *PanicController) ListTrafficMatchingLists(ctx context.Context, site string) ([]controller.TrafficMatchingList, error) {
	return []controller.TrafficMatchingList{}, nil
}

func (pc *PanicController) CreateTrafficMatchingList(ctx context.Context, site string, list controller.TrafficMatchingList) (controller.TrafficMatchingList, error) {
	panic("DryRun gate failed: CreateTrafficMatchingList called")
}

func (pc *PanicController) UpdateTrafficMatchingList(ctx context.Context, site string, list controller.TrafficMatchingList) error {
	panic("DryRun gate failed: UpdateTrafficMatchingList called")
}

func (pc *PanicController) DeleteTrafficMatchingList(ctx context.Context, site string, id string) error {
	panic("DryRun gate failed: DeleteTrafficMatchingList called")
}

func (pc *PanicController) HasFeature(ctx context.Context, site string, feature string) (bool, error) {
	return false, nil
}

func (pc *PanicController) ApplicationVersion(ctx context.Context, site string) (string, error) {
	return "10.6.106", nil
}

func (pc *PanicController) Ping(ctx context.Context) error {
	return nil
}

func (pc *PanicController) Close() error {
	return nil
}

func (pc *PanicController) InvalidateZoneCache(site string) {}

func (pc *PanicController) DiscoverSites(ctx context.Context) ([]string, error) {
	return nil, nil
}
