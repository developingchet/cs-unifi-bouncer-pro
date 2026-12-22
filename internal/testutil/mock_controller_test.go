package testutil_test

import (
	"context"
	"errors"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
)

// Tests of retries inject one failure and expect the next call to succeed.
func TestMockController_InjectedErrorIsReturnedOnce(t *testing.T) {
	m := testutil.NewMockController()
	ctx := context.Background()
	injected := errors.New("injected")
	m.SetError("ListFirewallGroups", injected)
	if _, err := m.ListFirewallGroups(ctx, "default"); !errors.Is(err, injected) {
		t.Fatalf("first call: err = %v, want the injected error", err)
	}
	if _, err := m.ListFirewallGroups(ctx, "default"); err != nil {
		t.Fatalf("second call: %v", err)
	}
}

// The API client returns freshly decoded slices. The mock must return copies
// too, or code that changes a listing would pass its test without an update.
func TestMockController_ListsAreCopies(t *testing.T) {
	m := testutil.NewMockController()
	ctx := context.Background()
	const site = "default"
	m.SetGroups(site, []controller.FirewallGroup{{ID: "group"}})
	m.SetRules(site, []controller.FirewallRule{{ID: "rule"}})
	m.SetPolicies(site, []controller.ZonePolicy{{ID: "policy"}})
	m.SetTMLs(site, []controller.TrafficMatchingList{{ID: "list"}})

	groups, _ := m.ListFirewallGroups(ctx, site)
	rules, _ := m.ListFirewallRules(ctx, site)
	policies, _ := m.ListZonePolicies(ctx, site)
	lists, _ := m.ListTrafficMatchingLists(ctx, site)
	groups[0].ID, rules[0].ID, policies[0].ID, lists[0].ID = "", "", "", ""

	groups, _ = m.ListFirewallGroups(ctx, site)
	rules, _ = m.ListFirewallRules(ctx, site)
	policies, _ = m.ListZonePolicies(ctx, site)
	lists, _ = m.ListTrafficMatchingLists(ctx, site)
	if groups[0].ID != "group" || rules[0].ID != "rule" || policies[0].ID != "policy" || lists[0].ID != "list" {
		t.Errorf("changing a listing changed the mock: %q, %q, %q, %q",
			groups[0].ID, rules[0].ID, policies[0].ID, lists[0].ID)
	}
}
