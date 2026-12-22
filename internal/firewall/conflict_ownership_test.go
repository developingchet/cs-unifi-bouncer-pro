package firewall

import (
	"context"
	"strings"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
)

// An object can take the name of a policy or rule between the listing and the
// create, which the controller then answers with a conflict.

func TestPolicyConflictLeavesForeignPolicyAlone(t *testing.T) {
	for _, tt := range []struct {
		name        string
		description string
		wantErr     bool
	}{
		{"foreign description", "allow the partner network", true},
		{"no description", "", true},
		{"managed description", "Managed by test", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
			zm := newTestZoneManager(ctrl, store, zoneTestNamer(t))
			zm.cfg.Description = "Managed by test"
			desired := controller.ZonePolicy{Name: "crowdsec-policy-a", Enabled: true, Action: "BLOCK",
				Description: zm.cfg.Description, TrafficMatchingListIDs: []string{"list"}}
			existing := desired
			existing.Action, existing.Description = "ALLOW", tt.description
			if _, err := ctrl.CreateZonePolicy(ctx, testSite, existing); err != nil {
				t.Fatal(err)
			}
			ctrl.SetError("CreateZonePolicy", &controller.ErrConflict{Msg: "already exists"})

			_, err := zm.ensurePolicy(ctx, testSite, desired, map[string]controller.ZonePolicy{}, false)
			policies, listErr := ctrl.ListZonePolicies(ctx, testSite)
			if listErr != nil || len(policies) != 1 {
				t.Fatalf("policies = %+v, %v; want one", policies, listErr)
			}
			if !tt.wantErr {
				if err != nil || policies[0].Action != "BLOCK" {
					t.Fatalf("own policy: err = %v, action = %s; want it repaired", err, policies[0].Action)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "different description") {
				t.Fatalf("err = %v, want a different description error", err)
			}
			if policies[0].Action != "ALLOW" {
				t.Errorf("foreign policy was changed to %s", policies[0].Action)
			}
			if cached, err := getCachedPolicy(store, testSite, desired.Name); err != nil || cached != nil {
				t.Errorf("record = %+v, %v; a foreign policy must not be recorded", cached, err)
			}
		})
	}
}

func TestRuleConflictLeavesForeignRuleAlone(t *testing.T) {
	ctx := context.Background()
	ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
	lm := newTestLegacyManager(ctrl, store, zoneTestNamer(t))
	desired := controller.FirewallRule{Name: "crowdsec-drop-v4-0", Enabled: true, Action: "drop", Ruleset: "WAN_IN",
		RuleIndex: 22000, Description: lm.cfg.Description, SrcFirewallGroupIDs: []string{"group"}}
	foreign := desired
	foreign.Action, foreign.Description = "accept", "allow the partner network"
	if _, err := ctrl.CreateFirewallRule(ctx, testSite, foreign); err != nil {
		t.Fatal(err)
	}
	ctrl.SetError("CreateFirewallRule", &controller.ErrConflict{Msg: "already exists"})

	_, err := lm.ensureRule(ctx, testSite, desired, 22000, map[string]controller.FirewallRule{}, false)
	if err == nil || !strings.Contains(err.Error(), "different description") {
		t.Fatalf("err = %v, want a different description error", err)
	}
	rules, err := ctrl.ListFirewallRules(ctx, testSite)
	if err != nil || len(rules) != 1 || rules[0].Action != "accept" {
		t.Fatalf("rules = %+v, %v; want the foreign rule unchanged", rules, err)
	}
}
