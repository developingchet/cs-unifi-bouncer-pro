package firewall

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

const testBan = "198.51.100.1"

// zoneManagerConfig is defaultManagerConfig in zone mode with pairs.
func zoneManagerConfig(pairs ...config.ZonePair) ManagerConfig {
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "zone"
	cfg.ZoneCfg.ZonePairs = pairs
	return cfg
}

// startBanned starts a new manager on ctrl and store, as a restart does, with
// testBan recorded, applied and written.
func startBanned(t *testing.T, cfg ManagerConfig, ctrl *testutil.MockController, store *testutil.MockStore) *managerImpl {
	t.Helper()
	ctx := context.Background()
	if err := testutil.PutBan(store, testBan, time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(cfg, ctrl, store, managerTestNamer(t), zerolog.Nop())
	if err := mgr.EnsureInfrastructure(ctx, []string{testSite}); err != nil {
		t.Fatalf("EnsureInfrastructure: %v", err)
	}
	if err := mgr.ApplyBan(ctx, testSite, testBan, false); err != nil {
		t.Fatal(err)
	}
	if err := mgr.SyncDirty(ctx, []string{testSite}); err != nil {
		t.Fatalf("SyncDirty: %v", err)
	}
	return mgr.(*managerImpl)
}

func reconcileOnce(t *testing.T, m Manager) {
	t.Helper()
	if _, err := m.Reconcile(context.Background(), []string{testSite}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
}

// filterLists returns the per-pair filter lists on the controller.
func filterLists(t *testing.T, ctrl *testutil.MockController) []controller.TrafficMatchingList {
	t.Helper()
	lists, err := ctrl.ListTrafficMatchingLists(context.Background(), testSite)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(lists, func(l controller.TrafficMatchingList) bool { return !isFilterTMLName(l.Name) })
}

// editFilterLists applies edit to every filter list, as a change in the UniFi
// UI would.
func editFilterLists(t *testing.T, ctrl *testutil.MockController, edit func([]controller.TrafficMatchingListItem) []controller.TrafficMatchingListItem) {
	t.Helper()
	lists, err := ctrl.ListTrafficMatchingLists(context.Background(), testSite)
	if err != nil {
		t.Fatal(err)
	}
	for i := range lists {
		if isFilterTMLName(lists[i].Name) {
			lists[i].Items = edit(slices.Clone(lists[i].Items))
		}
	}
	ctrl.SetTMLs(testSite, lists)
}

func TestEditedFilterListIsReplaced(t *testing.T) {
	ctx := context.Background()
	ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
	ctrl.RefuseReferencedListDeletes()
	pair := config.ZonePair{Src: "wan", Dst: "lan", DstPorts: []int{80}}
	startBanned(t, zoneManagerConfig(pair), ctrl, store)
	// A change of the ports moves the policy to a list named for its contents.
	pair.DstPorts = []int{443}
	m := startBanned(t, zoneManagerConfig(pair), ctrl, store)

	addPort := func(items []controller.TrafficMatchingListItem) []controller.TrafficMatchingListItem {
		return append(items, controller.TrafficMatchingListItem{Type: "PORT_NUMBER", Value: "8443"})
	}
	check := func(when string) {
		t.Helper()
		lists := filterLists(t, ctrl)
		if len(lists) != 1 || len(lists[0].Items) != 1 || lists[0].Items[0].Value != "443" {
			t.Fatalf("%s: filter lists = %+v, want one holding port 443", when, lists)
		}
		policies, err := ctrl.ListZonePolicies(ctx, testSite)
		if err != nil {
			t.Fatal(err)
		}
		if len(policies) != 1 || policies[0].DstPortTMLID != lists[0].ID {
			t.Fatalf("%s: policies = %+v, want one using list %s", when, policies, lists[0].ID)
		}
	}
	check("after the port change")
	for range 3 {
		editFilterLists(t, ctrl, addPort)
		reconcileOnce(t, m)
		check("reconcile after an edit")
		editFilterLists(t, ctrl, addPort)
		m = startBanned(t, zoneManagerConfig(pair), ctrl, store)
		check("restart after an edit")
	}
}

// TestFilterNamesLeaveNoCandidateTaken covers a base, a content-versioned and a
// numbered list that were all edited before any of them was replaced.
func TestFilterNamesLeaveNoCandidateTaken(t *testing.T) {
	ctx := context.Background()
	ctrl := testutil.NewMockController()
	zm := NewZoneManager(ZoneConfig{}, managerTestNamer(t), ctrl, testutil.NewMockStore(), zerolog.Nop())
	pair := config.ZonePair{Src: "wan", Dst: "lan", DstPorts: []int{443}}
	seen := map[string]bool{}
	for i := range 4 {
		ids, err := zm.ensurePortTMLs(ctx, testSite, []config.ZonePair{pair})
		if err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		id := ids[filterKey(pair)].DstTMLID
		if seen[id] {
			t.Fatalf("round %d returned the edited list %s", i, id)
		}
		seen[id] = true
		again, err := zm.ensurePortTMLs(ctx, testSite, []config.ZonePair{pair})
		if err != nil || again[filterKey(pair)].DstTMLID != id {
			t.Fatalf("round %d: second call = %+v, %v, want %s reused", i, again, err, id)
		}
		editFilterLists(t, ctrl, func([]controller.TrafficMatchingListItem) []controller.TrafficMatchingListItem {
			return []controller.TrafficMatchingListItem{{Type: "PORT_NUMBER", Value: "22"}}
		})
	}
	names := map[string]bool{}
	for _, l := range filterLists(t, ctrl) {
		if names[l.Name] {
			t.Errorf("list name %s used twice", l.Name)
		}
		names[l.Name] = true
	}
}

// TestDestinationIPNotationDoesNotReplaceLists: a list the controller returns in
// another notation than the configuration uses is the same list.
func TestDestinationIPNotationDoesNotReplaceLists(t *testing.T) {
	ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
	cfg := zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan",
		DstIPs: []string{"2001:DB8::0010", "203.0.113.7/24", "203.0.113.9/32", "203.0.113.9"}})
	cfg.EnableIPv6 = true
	startBanned(t, cfg, ctrl, store)

	var values []string
	for _, l := range filterLists(t, ctrl) {
		for _, item := range l.Items {
			values = append(values, item.Type+" "+item.Value)
		}
	}
	slices.Sort(values)
	want := []string{"IP_ADDRESS 2001:db8::10", "IP_ADDRESS 203.0.113.9", "SUBNET 203.0.113.0/24"}
	if !slices.Equal(values, want) {
		t.Errorf("filter items = %q, want %q", values, want)
	}

	editFilterLists(t, ctrl, func(items []controller.TrafficMatchingListItem) []controller.TrafficMatchingListItem {
		for i := range items {
			items[i].Value = strings.ToUpper(items[i].Value)
			if items[i].Value == "203.0.113.9" {
				items[i] = controller.TrafficMatchingListItem{Type: "SUBNET", Value: "203.0.113.9/32"}
			}
		}
		slices.Reverse(items)
		return items
	})
	ctrl.ResetCalls()
	startBanned(t, cfg, ctrl, store)
	for _, call := range []string{"CreateTrafficMatchingList", "DeleteTrafficMatchingList", "CreateZonePolicy"} {
		if got := ctrl.Calls(call); got != 0 {
			t.Errorf("%s called %d times although only the notation differs", call, got)
		}
	}
}

func TestCanonicalFilterIP(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":            "203.0.113.9",
		"203.0.113.9/32":         "203.0.113.9",
		"203.0.113.9/24":         "203.0.113.0/24",
		"2001:DB8:0::1":          "2001:db8::1",
		"2001:DB8::1/128":        "2001:db8::1",
		"2001:DB8::1/64":         "2001:db8::/64",
		"::ffff:203.0.113.9":     "203.0.113.9",
		"::ffff:203.0.113.0/120": "203.0.113.0/24",
		"not-an-address":         "not-an-address",
	} {
		if got := canonicalFilterIP(in); got != want {
			t.Errorf("canonicalFilterIP(%q) = %q, want %q", in, got, want)
		}
	}
}
