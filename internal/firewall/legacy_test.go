package firewall

import (
	"context"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

func newTestLegacyManager(ctrl controller.Controller, store storage.Store, namer *Namer) *LegacyManager {
	return NewLegacyManager(LegacyConfig{
		RuleIndexStartV4: 22000,
		RuleIndexStartV6: 27000,
		RulesetV4:        "WAN_IN",
		RulesetV6:        "WANv6_IN",
		BlockAction:      "drop",
		Description:      "test",
	}, namer, ctrl, store, zerolog.Nop())
}

func ensuredV4Shard(t *testing.T, ctrl controller.Controller, store storage.Store) *ShardManager {
	t.Helper()
	sm := NewShardManager(testSite, false, 5, testNamer(t), ctrl, store, zerolog.Nop(), 0, false, "legacy")
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}
	// With lazy creation, add a dummy IP to trigger shard allocation, then flush
	// to transition Pending→Active (giving the shard a real UniFi ID), then remove.
	if _, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Add dummy IP: %v", err)
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}
	if err := sm.Remove(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Remove dummy IP: %v", err)
	}
	return sm
}

func ensuredV6Shard(t *testing.T, ctrl controller.Controller, store storage.Store) *ShardManager {
	t.Helper()
	sm := NewShardManager(testSite, true, 5, testNamer(t), ctrl, store, zerolog.Nop(), 0, false, "legacy")
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}
	// With lazy creation, add a dummy IP to trigger shard allocation, then flush
	// to transition Pending→Active (giving the shard a real UniFi ID), then remove.
	if _, err := sm.Add(context.Background(), "2001:db8::1"); err != nil {
		t.Fatalf("Add dummy IP: %v", err)
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}
	if err := sm.Remove(context.Background(), "2001:db8::1"); err != nil {
		t.Fatalf("Remove dummy IP: %v", err)
	}
	return sm
}

func TestLegacyManager_EnsureRules_Create(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules: %v", err)
	}

	// One CreateFirewallRule call for the single v4 shard
	if got := ctrl.Calls("CreateFirewallRule"); got != 1 {
		t.Errorf("CreateFirewallRule calls: got %d, want 1", got)
	}
}

func TestLegacyManager_EnsureRules_Idempotent(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	// First call — creates the rule
	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules (first): %v", err)
	}

	// The rule was created and stored in bbolt; now the API should return it
	// (controller mock was updated by CreateFirewallRule, which added to rules list)
	firstCalls := ctrl.Calls("CreateFirewallRule")

	// Second call — rule exists in bbolt AND in API → no create call
	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules (second): %v", err)
	}

	if got := ctrl.Calls("CreateFirewallRule"); got != firstCalls {
		t.Errorf("second EnsureRules: CreateFirewallRule calls went from %d to %d; want no new calls",
			firstCalls, ctrl.Calls("CreateFirewallRule"))
	}
}

func TestLegacyManager_RepairsSparseShardRuleReference(t *testing.T) {
	ctx := context.Background()
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	ctrl.SetGroups(testSite, []controller.FirewallGroup{
		{ID: "group-0", Name: "crowdsec-block-v4-0", GroupType: "address-group", GroupMembers: []string{"1.1.1.1"}},
		{ID: "group-3", Name: "crowdsec-block-v4-3", GroupType: "address-group", GroupMembers: []string{"2.2.2.2"}},
	})
	ctrl.SetRules(testSite, []controller.FirewallRule{{
		ID: "rule-3", Name: "crowdsec-drop-v4-3", Enabled: true,
		RuleIndex: 22003, Action: "drop", Ruleset: "WAN_IN", Description: "test",
		Protocol: "all", SrcFirewallGroupIDs: []string{"group-0"},
	}})
	if err := store.SetPolicy(cacheKey(testSite, "crowdsec-drop-v4-3"), storage.PolicyRecord{UnifiID: "rule-3", Site: testSite, Mode: "legacy"}); err != nil {
		t.Fatal(err)
	}
	v4 := NewShardManager(testSite, false, 5, testNamer(t), ctrl, store, zerolog.Nop(), 0, false, "legacy")
	if err := v4.EnsureShards(ctx); err != nil {
		t.Fatal(err)
	}
	lm := newTestLegacyManager(ctrl, store, testNamer(t))
	if err := lm.EnsureRules(ctx, testSite, v4, nil); err != nil {
		t.Fatal(err)
	}
	rules, err := ctrl.ListFirewallRules(ctx, testSite)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if rule.Name == "crowdsec-drop-v4-3" {
			if len(rule.SrcFirewallGroupIDs) != 1 || rule.SrcFirewallGroupIDs[0] != "group-3" {
				t.Fatalf("sparse shard rule still points at wrong group: %+v", rule)
			}
			return
		}
	}
	t.Fatal("missing rule for sparse shard 3")
}

func TestLegacyManager_AdoptsAndRepairsRuleWithoutCache(t *testing.T) {
	ctx := context.Background()
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	ctrl.SetGroups(testSite, []controller.FirewallGroup{{
		ID: "group-3", Name: "crowdsec-block-v4-3", GroupType: "address-group", GroupMembers: []string{"2.2.2.2"},
	}})
	ctrl.SetRules(testSite, []controller.FirewallRule{{
		ID: "rule-3", Name: "crowdsec-drop-v4-3", Description: "test",
		Enabled: true, RuleIndex: 22003, Action: "drop", Ruleset: "WAN_IN",
		Protocol: "all", SrcFirewallGroupIDs: []string{"old-group"},
	}})
	v4 := NewShardManager(testSite, false, 5, testNamer(t), ctrl, store, zerolog.Nop(), 0, false, "legacy")
	if err := v4.EnsureShards(ctx); err != nil {
		t.Fatal(err)
	}
	lm := newTestLegacyManager(ctrl, store, testNamer(t))
	if err := lm.EnsureRules(ctx, testSite, v4, nil); err != nil {
		t.Fatal(err)
	}
	rules, err := ctrl.ListFirewallRules(ctx, testSite)
	if err != nil || len(rules) != 1 || len(rules[0].SrcFirewallGroupIDs) != 1 || rules[0].SrcFirewallGroupIDs[0] != "group-3" {
		t.Fatalf("rule was not repaired: %+v, %v", rules, err)
	}
	if ctrl.Calls("CreateFirewallRule") != 0 {
		t.Fatal("existing rule was recreated")
	}
}

func TestLegacyManager_EnsureRules_RecreatesDeleted(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	// First call — creates the rule and records it in bbolt
	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules (first): %v", err)
	}

	// Simulate rule being deleted from UniFi (clear the mock's rule list)
	ctrl.SetRules(testSite, nil)

	// Second call — bbolt has the policy record but the rule is gone from API
	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules (second): %v", err)
	}

	// Should have been recreated
	if got := ctrl.Calls("CreateFirewallRule"); got < 2 {
		t.Errorf("CreateFirewallRule calls: got %d, want >= 2 (initial + recreate)", got)
	}
}

func TestLegacyManager_EnsureRules_IPv6(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	v6 := ensuredV6Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	if err := lm.EnsureRules(context.Background(), testSite, v4, v6); err != nil {
		t.Fatalf("EnsureRules: %v", err)
	}

	// Should create rules for both v4 and v6 shards
	if got := ctrl.Calls("CreateFirewallRule"); got < 2 {
		t.Errorf("CreateFirewallRule calls: got %d, want >= 2 (v4 + v6)", got)
	}

	// Verify one rule uses WANv6_IN ruleset
	rules, err := ctrl.ListFirewallRules(context.Background(), testSite)
	if err != nil {
		t.Fatal(err)
	}
	hasV6Rule := false
	for _, r := range rules {
		if r.Ruleset == "WANv6_IN" {
			hasV6Rule = true
			break
		}
	}
	if !hasV6Rule {
		t.Error("no WANv6_IN rule created for v6 shard")
	}
}

func TestLegacyManager_RuleIndex(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules: %v", err)
	}

	rules, err := ctrl.ListFirewallRules(context.Background(), testSite)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) == 0 {
		t.Fatal("no rules created")
	}
	// First shard (index 0) should use RuleIndexStartV4 + 0 = 22000
	expected := 22000
	if rules[0].RuleIndex != expected {
		t.Errorf("RuleIndex: got %d, want %d", rules[0].RuleIndex, expected)
	}
}

// TestLegacyManager_EnsureRuleForShard_Create verifies that EnsureRuleForShard
// creates a rule for the given shard index when none exists.
func TestLegacyManager_EnsureRuleForShard_Create(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	groupIDs := v4.GroupIDs()
	if len(groupIDs) == 0 {
		t.Fatal("expected at least one shard")
	}

	if err := lm.EnsureRuleForShard(context.Background(), testSite, groupIDs[0], false, 0); err != nil {
		t.Fatalf("EnsureRuleForShard: %v", err)
	}

	if got := ctrl.Calls("CreateFirewallRule"); got != 1 {
		t.Errorf("CreateFirewallRule calls: got %d, want 1", got)
	}
}

// TestLegacyManager_EnsureRuleForShard_Idempotent verifies that calling
// EnsureRuleForShard twice does not create a duplicate rule.
func TestLegacyManager_EnsureRuleForShard_Idempotent(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	groupIDs := v4.GroupIDs()
	if err := lm.EnsureRuleForShard(context.Background(), testSite, groupIDs[0], false, 0); err != nil {
		t.Fatalf("EnsureRuleForShard (first): %v", err)
	}
	firstCalls := ctrl.Calls("CreateFirewallRule")

	if err := lm.EnsureRuleForShard(context.Background(), testSite, groupIDs[0], false, 0); err != nil {
		t.Fatalf("EnsureRuleForShard (second): %v", err)
	}
	if got := ctrl.Calls("CreateFirewallRule"); got != firstCalls {
		t.Errorf("second EnsureRuleForShard: CreateFirewallRule went from %d to %d; want no new calls",
			firstCalls, ctrl.Calls("CreateFirewallRule"))
	}
}

// TestLegacyManager_DeleteRuleForShard verifies that DeleteRuleForShard removes
// the rule and its bbolt record.
func TestLegacyManager_DeleteRuleForShard(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	groupIDs := v4.GroupIDs()
	// Create first
	if err := lm.EnsureRuleForShard(context.Background(), testSite, groupIDs[0], false, 0); err != nil {
		t.Fatalf("EnsureRuleForShard: %v", err)
	}

	// Delete
	if err := lm.DeleteRuleForShard(context.Background(), testSite, "group-without-rules", false, 0); err != nil {
		t.Fatalf("DeleteRuleForShard: %v", err)
	}

	if got := ctrl.Calls("DeleteFirewallRule"); got != 1 {
		t.Errorf("DeleteFirewallRule calls: got %d, want 1", got)
	}
}

// TestLegacyManager_DeleteRuleForShard_NoOp verifies that DeleteRuleForShard
// is a no-op when no rule record exists.
func TestLegacyManager_DeleteRuleForShard_NoOp(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	lm := newTestLegacyManager(ctrl, store, namer)

	// No rule was ever created
	if err := lm.DeleteRuleForShard(context.Background(), testSite, "group-without-rules", false, 0); err != nil {
		t.Fatalf("DeleteRuleForShard (no-op): %v", err)
	}
	if got := ctrl.Calls("DeleteFirewallRule"); got != 0 {
		t.Errorf("DeleteFirewallRule calls: got %d, want 0 (no-op)", got)
	}
}

// TestLegacyManager_EnsureRules_OrphanedAPIRule_Deleted verifies that EnsureRules
// removes a pre-existing legacy rule bearing the managed description that is no
// longer for any active shard — covering mode-switch leftovers, wiped bbolt, or
// stale rules from a prior shard count.
func TestLegacyManager_EnsureRules_OrphanedAPIRule_Deleted(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	// Pre-populate the API with a rule that has our description but is for shard
	// index 9 — far beyond any active shard. bbolt has no record of it.
	// The rule matches all structural guards the bouncer applies when creating rules.
	orphan := controller.FirewallRule{
		ID:                  "orphan-rule-id",
		Name:                "crowdsec-drop-v4-9",
		Description:         "test", // matches lm.cfg.Description
		Ruleset:             "WAN_IN",
		Action:              "drop",
		SrcFirewallGroupIDs: []string{"some-group-id"},
	}
	ctrl.SetRules(testSite, []controller.FirewallRule{orphan})

	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules: %v", err)
	}

	// The orphaned rule must be deleted; the active shard rule must be created.
	if got := ctrl.Calls("DeleteFirewallRule"); got != 1 {
		t.Errorf("DeleteFirewallRule calls: got %d, want 1 (orphan must be deleted)", got)
	}
	rules, err := ctrl.ListFirewallRules(context.Background(), testSite)
	if err != nil {
		t.Fatalf("ListFirewallRules: %v", err)
	}
	for _, r := range rules {
		if r.ID == "orphan-rule-id" {
			t.Error("orphaned rule was not removed from the API")
		}
	}
}

// TestLegacyManager_EnsureRules_OrphanWithoutDescription covers the classic
// API, which does not store descriptions: an orphan the bouncer cached by ID
// is swept, but an undescribed rule it has no record of is never deleted, even
// when its name looks managed.
func TestLegacyManager_EnsureRules_OrphanWithoutDescription(t *testing.T) {
	tests := []struct {
		name       string
		cached     bool
		wantDelete bool
	}{
		{name: "cached by ID: swept", cached: true, wantDelete: true},
		{name: "no record: kept", cached: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := testutil.NewMockController()
			store := newBboltStore(t)
			v4 := ensuredV4Shard(t, ctrl, store)
			lm := newTestLegacyManager(ctrl, store, testNamer(t))
			orphan := controller.FirewallRule{
				ID: "orphan-rule-id", Name: "crowdsec-drop-v4-9",
				Ruleset: "WAN_IN", Action: "drop", SrcFirewallGroupIDs: []string{"gone-group"},
			}
			ctrl.SetRules(testSite, []controller.FirewallRule{orphan})
			if tt.cached {
				if err := setCachedPolicy(store, testSite, orphan.Name, storage.PolicyRecord{UnifiID: orphan.ID, Site: testSite, Mode: "legacy"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
				t.Fatalf("EnsureRules: %v", err)
			}
			if got := ctrl.Calls("DeleteFirewallRule") == 1; got != tt.wantDelete {
				t.Errorf("orphan deleted = %v, want %v", got, tt.wantDelete)
			}
		})
	}
}

// TestLegacyManager_EnsureRules_UnmanagedAPIRule_Preserved verifies that a
// pre-existing rule with a different description is left alone by the orphan sweep.
func TestLegacyManager_EnsureRules_UnmanagedAPIRule_Preserved(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	// A rule that looks like ours by name but carries a user-defined description.
	userRule := controller.FirewallRule{
		ID:          "user-rule-id",
		Name:        "crowdsec-drop-v4-9",
		Description: "created by hand",
		Ruleset:     "WAN_IN",
		Action:      "drop",
	}
	otherRule := controller.FirewallRule{
		ID:                  "unrelated-rule-id",
		Name:                "unrelated-rule",
		Description:         "test",
		Ruleset:             "WAN_IN",
		Action:              "drop",
		SrcFirewallGroupIDs: []string{"some-group-id"},
	}
	ctrl.SetRules(testSite, []controller.FirewallRule{userRule, otherRule})

	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules: %v", err)
	}

	if got := ctrl.Calls("DeleteFirewallRule"); got != 0 {
		t.Errorf("DeleteFirewallRule calls: got %d, want 0 (unmanaged rule must be preserved)", got)
	}
}

// TestLegacyManager_EnsureRules_WrongRuleset_Preserved verifies that a rule
// with our description but in a ruleset the bouncer never writes to is not deleted.
func TestLegacyManager_EnsureRules_WrongRuleset_Preserved(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	// Rule has our description and action but lives in a ruleset we don't manage.
	wrongRulesetRule := controller.FirewallRule{
		ID:                  "wrong-ruleset-id",
		Name:                "crowdsec-drop-v4-9",
		Description:         "test",
		Action:              "drop",
		Ruleset:             "LAN_IN", // not WAN_IN or WANv6_IN
		SrcFirewallGroupIDs: []string{"some-group"},
	}
	ctrl.SetRules(testSite, []controller.FirewallRule{wrongRulesetRule})

	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules: %v", err)
	}

	if got := ctrl.Calls("DeleteFirewallRule"); got != 0 {
		t.Errorf("DeleteFirewallRule calls: got %d, want 0 (wrong-ruleset rule must be preserved)", got)
	}
}

// TestLegacyManager_EnsureRules_NoSrcGroup_Preserved verifies that a rule with
// our description but no SrcFirewallGroupIDs (which the bouncer always sets) is
// not deleted — it could not have been created by the bouncer.
func TestLegacyManager_EnsureRules_NoSrcGroup_Preserved(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	noSrcGroupRule := controller.FirewallRule{
		ID:                  "no-src-group-id",
		Name:                "crowdsec-drop-v4-9",
		Description:         "test",
		Action:              "drop",
		Ruleset:             "WAN_IN",
		SrcFirewallGroupIDs: nil, // the bouncer always sets at least one group
	}
	ctrl.SetRules(testSite, []controller.FirewallRule{noSrcGroupRule})

	if err := lm.EnsureRules(context.Background(), testSite, v4, nil); err != nil {
		t.Fatalf("EnsureRules: %v", err)
	}

	if got := ctrl.Calls("DeleteFirewallRule"); got != 0 {
		t.Errorf("DeleteFirewallRule calls: got %d, want 0 (no-src-group rule must be preserved)", got)
	}
}

// TestLegacyManager_EnsureRules_ListsOnce verifies that EnsureRules calls
// ListFirewallRules exactly once even when both v4 and v6 shards are present.
func TestLegacyManager_EnsureRules_ListsOnce(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer := testNamer(t)

	v4 := ensuredV4Shard(t, ctrl, store)
	v6 := ensuredV6Shard(t, ctrl, store)
	lm := newTestLegacyManager(ctrl, store, namer)

	listsBefore := ctrl.Calls("ListFirewallRules")

	if err := lm.EnsureRules(context.Background(), testSite, v4, v6); err != nil {
		t.Fatalf("EnsureRules: %v", err)
	}

	// v4 + v6 = 2 ensureRulesForFamily calls, but ListFirewallRules must be 1.
	if got := ctrl.Calls("ListFirewallRules") - listsBefore; got != 1 {
		t.Errorf("ListFirewallRules calls = %d, want 1", got)
	}
}
