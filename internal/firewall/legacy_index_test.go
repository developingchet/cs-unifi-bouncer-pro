package firewall

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

// ruleIndexes returns the index of every rule on ctrl by rule name.
func ruleIndexes(t *testing.T, ctrl *testutil.MockController) map[string]int {
	t.Helper()
	rules, err := ctrl.ListFirewallRules(context.Background(), testSite)
	if err != nil {
		t.Fatal(err)
	}
	indexes := make(map[string]int, len(rules))
	for _, r := range rules {
		indexes[r.Name] = r.RuleIndex
	}
	return indexes
}

func ruleWrites(ctrl *testutil.MockController) int {
	return ctrl.Calls("CreateFirewallRule") + ctrl.Calls("UpdateFirewallRule") + ctrl.Calls("DeleteFirewallRule")
}

// TestLegacyRuleMovesAsideForARuleHoldingItsIndex: UniFi refuses two rules
// with one index in a ruleset, so a shard whose index the user's rule holds
// is blocked from a free index, and moves back once its own is free again.
func TestLegacyRuleMovesAsideForARuleHoldingItsIndex(t *testing.T) {
	const ours = "crowdsec-drop-v4-0"
	ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
	m := startBanned(t, defaultManagerConfig(), ctrl, store)
	theirs := onlyRule(t, ctrl)
	theirs.Name, theirs.Action, theirs.SrcFirewallGroupIDs = "User rule", "accept", []string{"user-group"}
	ctrl.SetRules(testSite, []controller.FirewallRule{theirs})

	reconcileOnce(t, m)
	want := map[string]int{"User rule": 22000, ours: 21999}
	if got := ruleIndexes(t, ctrl); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("rule indexes = %v, want %v", got, want)
	}

	ctrl.ResetCalls()
	for range 3 {
		reconcileOnce(t, m)
	}
	m = startBanned(t, defaultManagerConfig(), ctrl, store)
	reconcileOnce(t, m)
	// A lost database leaves only the rule's name to recognise it by.
	m = startBanned(t, defaultManagerConfig(), ctrl, testutil.NewMockStore())
	reconcileOnce(t, m)
	if got := ruleWrites(ctrl); got != 0 {
		t.Errorf("%d rule writes while nothing changed, want 0", got)
	}
	if got := ruleIndexes(t, ctrl); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rule indexes after reconciles and restarts = %v, want %v", got, want)
	}

	rules, err := ctrl.ListFirewallRules(context.Background(), testSite)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.SetRules(testSite, slices.DeleteFunc(rules, func(r controller.FirewallRule) bool { return r.ID == theirs.ID }))
	for range 2 {
		reconcileOnce(t, m)
	}
	if got := onlyRule(t, ctrl); got.Name != ours || got.RuleIndex != 22000 {
		t.Errorf("rule once its index is free = %+v, want %s at 22000", got, ours)
	}
	if got := ctrl.Calls("UpdateFirewallRule"); got != 1 {
		t.Errorf("UpdateFirewallRule calls = %d, want one move back", got)
	}
}

// TestDisplacedLegacyRulesLeaveTheIndexesOfOtherShardsFree covers two shards
// that lost their index and one opened afterwards.
func TestDisplacedLegacyRulesLeaveTheIndexesOfOtherShardsFree(t *testing.T) {
	ctx := context.Background()
	ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
	ctrl.SetRules(testSite, []controller.FirewallRule{
		{ID: "user-0", Name: "first", Ruleset: "WAN_IN", RuleIndex: 22000, Action: "accept"},
		{ID: "user-1", Name: "second", Ruleset: "WAN_IN", RuleIndex: 22001, Action: "accept"},
	})
	m := startBanned(t, defaultManagerConfig(), ctrl, store)
	for i := 2; i <= 11; i++ { // five addresses to a shard
		ip := fmt.Sprintf("198.51.100.%d", i)
		if err := testutil.PutBan(store, ip, time.Time{}, false); err != nil {
			t.Fatal(err)
		}
		if err := m.ApplyBan(ctx, testSite, ip, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.SyncDirty(ctx, []string{testSite}); err != nil {
		t.Fatalf("SyncDirty: %v", err)
	}
	want := map[string]int{"first": 22000, "second": 22001,
		"crowdsec-drop-v4-0": 21999, "crowdsec-drop-v4-1": 21998, "crowdsec-drop-v4-2": 22002}
	if got := ruleIndexes(t, ctrl); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("rule indexes = %v, want %v", got, want)
	}
	ctrl.ResetCalls()
	for range 3 {
		reconcileOnce(t, m)
	}
	if got := ruleWrites(ctrl); got != 0 {
		t.Errorf("%d rule writes while nothing changed, want 0", got)
	}
}

func TestPreviewAcceptsADisplacedLegacyRule(t *testing.T) {
	ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
	ctrl.SetRules(testSite, []controller.FirewallRule{
		{ID: "user-0", Name: "first", Ruleset: "WAN_IN", RuleIndex: 22000, Action: "accept"}})
	startBanned(t, defaultManagerConfig(), ctrl, store)
	cfg := defaultManagerConfig()
	cfg.DryRun = true
	dry := NewManager(cfg, ctrl, store, managerTestNamer(t), zerolog.Nop())
	plans, err := Preview(context.Background(), dry, []string{testSite})
	if err != nil || len(plans) != 1 {
		t.Fatalf("Preview = %+v, %v", plans, err)
	}
	if p := plans[0]; len(p.Create)+len(p.Replace)+len(p.Retire) != 0 {
		t.Errorf("plan = %+v, want no rule change", p)
	}
}

func TestFreeRuleIndex(t *testing.T) {
	// held returns one rule in WAN_IN for each index from first to last.
	held := func(first, last int) []controller.FirewallRule {
		var rules []controller.FirewallRule
		for i := first; i <= last; i++ {
			rules = append(rules, controller.FirewallRule{ID: fmt.Sprint(i), Ruleset: "WAN_IN", RuleIndex: i})
		}
		return rules
	}
	tests := []struct {
		name          string
		start, wanted int
		id            string
		rules         []controller.FirewallRule
		want          int
		wantErr       bool
	}{
		{name: "nothing listed", start: 22000, wanted: 22001, want: 22001},
		{name: "held by the rule itself", start: 22000, wanted: 22000, id: "22000", rules: held(22000, 22000), want: 22000},
		{name: "held by another rule", start: 22000, wanted: 22000, rules: held(22000, 22000), want: 21999},
		{name: "held in another ruleset", start: 22000, wanted: 22000, want: 22000,
			rules: []controller.FirewallRule{{ID: "a", Ruleset: "LAN_IN", RuleIndex: 22000}}},
		{name: "next lower index held too", start: 22000, wanted: 22001, rules: held(21998, 22001), want: 21997},
		{name: "keeps the index it was given", start: 22000, wanted: 22000, id: "21998", rules: held(21998, 22000), want: 21998},
		{name: "start at the bottom of its band", start: 20000, wanted: 20000, rules: held(20000, 20000), want: 20500},
		{name: "start at the bottom of the band after the predefined rules", start: 40000, wanted: 40001, rules: held(40001, 40001), want: 40500},
		{name: "four digits", start: 2000, wanted: 2000, rules: held(2000, 2000), want: 2500},
		{name: "start outside every band", start: 10000, wanted: 10000, rules: held(10000, 10000), want: 9999},
		{name: "band full", start: 2000, wanted: 2000, rules: held(2000, 2999), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			desired := controller.FirewallRule{Ruleset: "WAN_IN", RuleIndex: tt.wanted}
			got, err := freeRuleIndex(desired, tt.start, tt.id, slices.Values(tt.rules))
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("freeRuleIndex = %d, %v, want %d, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
