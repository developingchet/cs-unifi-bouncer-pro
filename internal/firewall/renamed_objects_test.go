package firewall

import (
	"context"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
)

func onlyPolicy(t *testing.T, ctrl *testutil.MockController) controller.ZonePolicy {
	t.Helper()
	policies, err := ctrl.ListZonePolicies(context.Background(), testSite)
	if err != nil || len(policies) != 1 {
		t.Fatalf("policies = %+v, %v, want exactly one", policies, err)
	}
	return policies[0]
}

func onlyRule(t *testing.T, ctrl *testutil.MockController) controller.FirewallRule {
	t.Helper()
	rules, err := ctrl.ListFirewallRules(context.Background(), testSite)
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules = %+v, %v, want exactly one", rules, err)
	}
	return rules[0]
}

func TestRenamedZonePolicyGetsItsNameBack(t *testing.T) {
	for name, pair := range map[string]config.ZonePair{
		"updated in place":           {Src: "wan", Dst: "lan"},
		"replaced for its filters":   {Src: "wan", Dst: "lan", DstPorts: []int{443}},
		"egress, replaced as filter": {Src: "lan", Dst: "wan", Egress: true},
	} {
		t.Run(name, func(t *testing.T) {
			ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
			m := startBanned(t, zoneManagerConfig(pair), ctrl, store)
			want := onlyPolicy(t, ctrl)

			// The second name keeps the managed prefix, so an orphan sweep
			// working from the old listing would take it for a leftover.
			for _, newName := range []string{"Block CrowdSec", want.Name + "-old"} {
				renamed := onlyPolicy(t, ctrl)
				renamed.Name = newName
				ctrl.SetPolicies(testSite, []controller.ZonePolicy{renamed})
				reconcileOnce(t, m)

				got := onlyPolicy(t, ctrl)
				if got.Name != want.Name || policyListID(got) != policyListID(want) {
					t.Errorf("policy after renaming to %q = %+v, want name %q", newName, got, want.Name)
				}
				if ev := m.Evidence(testSite, testBan, false); ev != "acknowledged" {
					t.Errorf("evidence = %q, want acknowledged", ev)
				}
			}
		})
	}
}

// TestRenamedAndChangedZonePolicyIsLeftAlone: a policy someone turned into
// their own is neither changed nor deleted, and the shard gets a new policy.
func TestRenamedAndChangedZonePolicyIsLeftAlone(t *testing.T) {
	changes := map[string]func(*controller.ZonePolicy){
		"description": func(p *controller.ZonePolicy) { p.Description = "mine" },
		"action":      func(p *controller.ZonePolicy) { p.Action = "ALLOW" },
		"list":        func(p *controller.ZonePolicy) { p.TrafficMatchingListIDs = []string{"user-list"} },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
			m := startBanned(t, zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan"}), ctrl, store)
			original := onlyPolicy(t, ctrl)
			theirs := original
			theirs.Name = "User policy"
			change(&theirs)
			ctrl.SetPolicies(testSite, []controller.ZonePolicy{theirs})
			for range 2 {
				reconcileOnce(t, m)
			}

			policies, err := ctrl.ListZonePolicies(context.Background(), testSite)
			if err != nil || len(policies) != 2 {
				t.Fatalf("policies = %+v, %v, want the user's and a new one", policies, err)
			}
			for _, p := range policies {
				if p.ID == theirs.ID && (needsUpdateZonePolicy(p, theirs) || p.Name != theirs.Name) {
					t.Errorf("user policy changed to %+v", p)
				}
				if p.ID != theirs.ID && p.Name != original.Name {
					t.Errorf("new policy = %+v, want name %s", p, original.Name)
				}
			}
		})
	}
}

func TestRenamedLegacyRuleGetsItsNameBack(t *testing.T) {
	for _, description := range []string{"", "test"} { // the classic API stores none
		ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
		m := startBanned(t, defaultManagerConfig(), ctrl, store)
		want := onlyRule(t, ctrl)
		for _, newName := range []string{"Block CrowdSec", want.Name + "-old"} {
			renamed := onlyRule(t, ctrl)
			renamed.Name, renamed.Description = newName, description
			ctrl.SetRules(testSite, []controller.FirewallRule{renamed})
			reconcileOnce(t, m)
			if got := onlyRule(t, ctrl); got.ID != want.ID || got.Name != want.Name {
				t.Errorf("rule after renaming to %q (description %q) = %+v, want name %q", newName, description, got, want.Name)
			}
		}
	}
}

func TestRenamedAndChangedLegacyRuleIsLeftAlone(t *testing.T) {
	changes := map[string]func(*controller.FirewallRule){
		"description": func(r *controller.FirewallRule) { r.Description = "mine" },
		"action":      func(r *controller.FirewallRule) { r.Action = "accept" },
		"group":       func(r *controller.FirewallRule) { r.SrcFirewallGroupIDs = []string{"user-group"} },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
			m := startBanned(t, defaultManagerConfig(), ctrl, store)
			theirs := onlyRule(t, ctrl)
			original := theirs.Name
			theirs.Name = "User rule"
			change(&theirs)
			ctrl.SetRules(testSite, []controller.FirewallRule{theirs})
			for range 2 {
				reconcileOnce(t, m)
			}

			rules, err := ctrl.ListFirewallRules(context.Background(), testSite)
			if err != nil || len(rules) != 2 {
				t.Fatalf("rules = %+v, %v, want the user's and a new one", rules, err)
			}
			for _, r := range rules {
				if r.ID == theirs.ID && r.Name != theirs.Name {
					t.Errorf("user rule changed to %+v", r)
				}
				if r.ID != theirs.ID && r.Name != original {
					t.Errorf("new rule = %+v, want name %s", r, original)
				}
			}
		})
	}
}

// TestRenamedPolicyIsNotDuplicatedOnA404: a restarting controller answers 404
// for everything, so the policy still listed under its new name must not be
// taken for deleted.
func TestRenamedPolicyIsNotDuplicatedOnA404(t *testing.T) {
	ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
	m := startBanned(t, zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan"}), ctrl, store)
	want := onlyPolicy(t, ctrl).Name
	renamed := onlyPolicy(t, ctrl)
	renamed.Name = "Block CrowdSec"
	ctrl.SetPolicies(testSite, []controller.ZonePolicy{renamed})
	ctrl.SetError("UpdateZonePolicy", &controller.ErrNotFound{})

	if _, err := m.Reconcile(context.Background(), []string{testSite}); err == nil {
		t.Fatal("Reconcile succeeded although the policy update failed")
	}
	if got := onlyPolicy(t, ctrl); got.ID != renamed.ID {
		t.Fatalf("policy = %+v, want the renamed one kept", got)
	}
	reconcileOnce(t, m)
	if got := onlyPolicy(t, ctrl); got.Name != want {
		t.Errorf("policy after the retry = %+v, want name %s", got, want)
	}
}

func TestUnrelatedObjectsMayShareAName(t *testing.T) {
	ctx := context.Background()
	t.Run("lists", func(t *testing.T) {
		ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
		ctrl.SetTMLs(testSite, []controller.TrafficMatchingList{
			{ID: "a", Name: "Servers", Type: "PORTS"}, {ID: "b", Name: "Servers", Type: "IPV4_ADDRESSES"}})
		m := startBanned(t, zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan"}), ctrl, store)
		reconcileOnce(t, m)
	})
	t.Run("groups", func(t *testing.T) {
		ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
		ctrl.SetGroups(testSite, []controller.FirewallGroup{
			{ID: "a", Name: "Servers", GroupType: "address-group"}, {ID: "b", Name: "Servers", GroupType: "port-group"}})
		m := startBanned(t, defaultManagerConfig(), ctrl, store)
		reconcileOnce(t, m)
	})
	t.Run("two lists named like a shard are refused", func(t *testing.T) {
		m, ctrl, _ := newTestManager(t, zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan"}))
		ctrl.SetTMLs(testSite, []controller.TrafficMatchingList{
			{ID: "a", Name: "crowdsec-block-v4-0", Type: "IPV4_ADDRESSES"},
			{ID: "b", Name: "crowdsec-block-v4-0", Type: "IPV4_ADDRESSES"}})
		if err := m.LoadInfrastructure(ctx, []string{testSite}); err == nil {
			t.Error("LoadInfrastructure picked one of two lists named like its shard")
		}
	})
}
