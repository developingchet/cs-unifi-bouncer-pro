package firewall

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

// zoneDrainFixture seeds a zone-mode controller with everything a bouncer
// with port filters leaves behind, plus objects that belong to someone else.
func zoneDrainFixture(t *testing.T, dryRun bool) (Manager, *stagedPolicyFixture) {
	t.Helper()
	f := newStagedPolicyFixture(t)
	cfg := defaultManagerConfig()
	cfg.FirewallMode = "zone"
	cfg.DryRun = dryRun
	cfg.ZoneCfg.ZonePairs = []config.ZonePair{{Src: "wan", Dst: "lan"}}
	mgr := NewManager(cfg, f.ctrl, f.zm.store, managerTestNamer(t), f.zm.log)
	foreign := controller.ZonePolicy{ID: "foreign", Name: "user-policy", Action: "BLOCK", Description: "someone else",
		DstPortTMLID: "shared-ports"}
	f.ctrl.SetPolicies(testSite, []controller.ZonePolicy{f.block, f.stagedCopy(), foreign})
	f.ctrl.SetTMLs(testSite, []controller.TrafficMatchingList{
		{ID: "shared-ports", Name: filterDstPortsPrefix + "wan-lan-abc", Type: "PORTS"},
		{ID: "unused-ports", Name: filterSrcPortsPrefix + "wan-lan", Type: "PORTS"},
		{ID: "unused-ips", Name: filterDstIPsV4Prefix + "wan-lan", Type: "IPV4_ADDRESSES"},
		{ID: "user-list", Name: "my-own-list", Type: "PORTS"},
	})
	if err := mgr.PrepareDrain(context.Background(), []string{testSite}); err != nil {
		t.Fatal(err)
	}
	return mgr, f
}

func TestDrainRemovesStagedPoliciesAndFilterLists(t *testing.T) {
	ctx := context.Background()
	mgr, f := zoneDrainFixture(t, false)

	if err := mgr.Drain(ctx, []string{testSite}); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	policies, err := f.ctrl.ListZonePolicies(ctx, testSite)
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 1 || policies[0].ID != "foreign" {
		t.Errorf("policies after drain = %+v, want only the foreign policy", policies)
	}
	tmls, err := f.ctrl.ListTrafficMatchingLists(ctx, testSite)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, tml := range tmls {
		left = append(left, tml.ID)
	}
	want := map[string]bool{"shared-ports": true, "user-list": true}
	if len(left) != len(want) {
		t.Fatalf("lists after drain = %v, want %v kept", left, want)
	}
	for _, id := range left {
		if !want[id] {
			t.Errorf("list %s survived the drain", id)
		}
	}
}

func TestDrainDryRunLeavesStagedPoliciesAndFilterLists(t *testing.T) {
	ctx := context.Background()
	mgr, f := zoneDrainFixture(t, true)

	if err := mgr.Drain(ctx, []string{testSite}); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	for _, call := range []string{"DeleteZonePolicy", "DeleteTrafficMatchingList"} {
		if got := f.ctrl.Calls(call); got != 0 {
			t.Errorf("%s called %d times in a dry run", call, got)
		}
	}
}

// TestDrainWithoutPolicyRecords covers a lost database: the shard lists are
// found by name, and the block policies that reference them have to go first.
func TestDrainWithoutPolicyRecords(t *testing.T) {
	ctx := context.Background()
	for _, dryRun := range []bool{true, false} {
		ctrl := testutil.NewMockController()
		ctrl.RefuseReferencedListDeletes()
		cfg := zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan", DstPorts: []int{443}},
			config.ZonePair{Src: "lan", Dst: "wan", Egress: true})
		startBanned(t, cfg, ctrl, testutil.NewMockStore())
		owned, err := ctrl.ListZonePolicies(ctx, testSite)
		if err != nil || len(owned) != 2 {
			t.Fatalf("policies = %+v, %v, want one per pair", owned, err)
		}
		// Named or described like the bouncer's, but not both.
		foreign := []controller.ZonePolicy{
			{ID: "other-description", Name: "crowdsec-policy-mine", Action: "BLOCK", Description: "mine", DstZone: "lan"},
			{ID: "other-name", Name: "mine", Action: "BLOCK", Description: "test", DstZone: "lan"},
			{ID: "other-action", Name: "crowdsec-policy-mine", Action: "ALLOW", Description: "test", DstZone: "lan"},
			{ID: "other-list", Name: "crowdsec-policy-elsewhere", Action: "BLOCK", Description: "test",
				TrafficMatchingListIDs: []string{"user-list"}},
		}
		if dryRun {
			for i := range foreign[:3] {
				foreign[i].TrafficMatchingListIDs = []string{policyListID(owned[0])}
			}
		}
		ctrl.SetPolicies(testSite, append(owned, foreign...))

		cfg.DryRun = dryRun
		var logs bytes.Buffer
		fresh := NewManager(cfg, ctrl, testutil.NewMockStore(), managerTestNamer(t), zerolog.New(&logs))
		if err := fresh.PrepareDrain(ctx, []string{testSite}); err != nil {
			t.Fatal(err)
		}
		if err := fresh.Drain(ctx, []string{testSite}); err != nil {
			t.Fatalf("Drain (dry run %v): %v", dryRun, err)
		}
		left, err := ctrl.ListZonePolicies(ctx, testSite)
		if err != nil {
			t.Fatal(err)
		}
		if dryRun {
			if got := strings.Count(logs.String(), "[DRY-RUN] would delete unrecorded zone policy"); got != 2 || len(left) != 6 {
				t.Errorf("dry run previewed %d policies and left %d, want 2 and 6:\n%s", got, len(left), logs.String())
			}
			continue
		}
		if len(left) != len(foreign) {
			t.Errorf("policies after drain = %+v, want only the four foreign ones", left)
		}
		lists, err := ctrl.ListTrafficMatchingLists(ctx, testSite)
		if err != nil || len(lists) != 0 {
			t.Errorf("lists after drain = %+v, %v, want none", lists, err)
		}
	}
}

// TestDrainKeepsUnownedPoliciesOfItsLists: a policy the bouncer cannot prove to
// be its own stops the drain of the list it uses instead of being deleted.
func TestDrainKeepsUnownedPoliciesOfItsLists(t *testing.T) {
	ctx := context.Background()
	ctrl := testutil.NewMockController()
	ctrl.RefuseReferencedListDeletes()
	cfg := zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan"})
	startBanned(t, cfg, ctrl, testutil.NewMockStore())
	policies, err := ctrl.ListZonePolicies(ctx, testSite)
	if err != nil {
		t.Fatal(err)
	}
	policies = append(policies, controller.ZonePolicy{ID: "user", Name: "mine", Action: "BLOCK", Description: "test",
		TrafficMatchingListIDs: policies[0].TrafficMatchingListIDs})
	ctrl.SetPolicies(testSite, policies)

	fresh := NewManager(cfg, ctrl, testutil.NewMockStore(), managerTestNamer(t), zerolog.Nop())
	if err := fresh.PrepareDrain(ctx, []string{testSite}); err != nil {
		t.Fatal(err)
	}
	if err := fresh.Drain(ctx, []string{testSite}); err == nil {
		t.Error("Drain succeeded although a user's policy still uses the list")
	}
	left, err := ctrl.ListZonePolicies(ctx, testSite)
	if err != nil || len(left) != 1 || left[0].ID != "user" {
		t.Errorf("policies after drain = %+v, %v, want only the user's", left, err)
	}
}
