package firewall

import (
	"context"
	"errors"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

// removals are the ways the only shard of testSite goes away without a repair
// of its policy or rule first.
var removals = map[string]func(*testing.T, *managerImpl, *testutil.MockController, *testutil.MockStore){
	"prune": func(t *testing.T, m *managerImpl, _ *testutil.MockController, store *testutil.MockStore) {
		t.Helper()
		if err := store.BanDelete(testBan); err != nil {
			t.Fatal(err)
		}
		reconcileOnce(t, m)
	},
	"drain": func(t *testing.T, m *managerImpl, ctrl *testutil.MockController, store *testutil.MockStore) {
		t.Helper()
		ctx := context.Background()
		d := NewManager(m.cfg, ctrl, store, managerTestNamer(t), zerolog.Nop())
		if err := d.PrepareDrain(ctx, []string{testSite}); err != nil {
			t.Fatal(err)
		}
		if err := d.Drain(ctx, []string{testSite}); err != nil {
			t.Fatalf("Drain: %v", err)
		}
	},
}

// wantNoPolicyRecords fails the test when the database still records a policy
// or rule.
func wantNoPolicyRecords(t *testing.T, store *testutil.MockStore) {
	t.Helper()
	records, err := store.ListPolicies()
	if err != nil || len(records) != 0 {
		t.Errorf("policy records = %+v, %v, want none", records, err)
	}
}

// TestShardRemovalKeepsATakenOverZonePolicy: a policy the user renamed and
// changed stays when its shard goes, although the database still records it.
func TestShardRemovalKeepsATakenOverZonePolicy(t *testing.T) {
	changes := map[string]func(*controller.ZonePolicy){
		"description": func(p *controller.ZonePolicy) { p.Description = "mine" },
		"action":      func(p *controller.ZonePolicy) { p.Action = "ALLOW" },
		"list":        func(p *controller.ZonePolicy) { p.TrafficMatchingListIDs = []string{"user-list"} },
	}
	for how, remove := range removals {
		for change, apply := range changes {
			t.Run(how+" after a changed "+change, func(t *testing.T) {
				ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
				m := startBanned(t, zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan"}), ctrl, store)
				theirs := onlyPolicy(t, ctrl)
				theirs.Name = "User policy"
				apply(&theirs)
				ctrl.SetPolicies(testSite, []controller.ZonePolicy{theirs})
				remove(t, m, ctrl, store)
				if got := onlyPolicy(t, ctrl); got.ID != theirs.ID {
					t.Errorf("policy left = %+v, want the user's", got)
				}
				wantNoPolicyRecords(t, store)
			})
		}
	}
}

func TestShardRemovalKeepsATakenOverLegacyRule(t *testing.T) {
	changes := map[string]func(*controller.FirewallRule){
		"description": func(r *controller.FirewallRule) { r.Description = "mine" },
		"action":      func(r *controller.FirewallRule) { r.Action = "accept" },
		"group":       func(r *controller.FirewallRule) { r.SrcFirewallGroupIDs = []string{"user-group"} },
	}
	for how, remove := range removals {
		for change, apply := range changes {
			t.Run(how+" after a changed "+change, func(t *testing.T) {
				ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
				m := startBanned(t, defaultManagerConfig(), ctrl, store)
				theirs := onlyRule(t, ctrl)
				theirs.Name = "User rule"
				apply(&theirs)
				ctrl.SetRules(testSite, []controller.FirewallRule{theirs})
				remove(t, m, ctrl, store)
				if got := onlyRule(t, ctrl); got.ID != theirs.ID {
					t.Errorf("rule left = %+v, want the user's", got)
				}
				wantNoPolicyRecords(t, store)
			})
		}
	}
}

// TestShardRemovalDeletesARenamedObject: an object that was only renamed is
// still the bouncer's and references the shard's list or group, which UniFi
// would otherwise refuse to delete.
func TestShardRemovalDeletesARenamedObject(t *testing.T) {
	ctx := context.Background()
	pairs := map[string]config.ZonePair{
		"zone":        {Src: "wan", Dst: "lan"},
		"zone egress": {Src: "lan", Dst: "wan", Egress: true},
	}
	for how, remove := range removals {
		for name, pair := range pairs {
			t.Run(name+" "+how, func(t *testing.T) {
				ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
				ctrl.RefuseReferencedListDeletes()
				m := startBanned(t, zoneManagerConfig(pair), ctrl, store)
				renamed := onlyPolicy(t, ctrl)
				renamed.Name = "Block CrowdSec"
				ctrl.SetPolicies(testSite, []controller.ZonePolicy{renamed})
				remove(t, m, ctrl, store)
				policies, _ := ctrl.ListZonePolicies(ctx, testSite)
				lists, _ := ctrl.ListTrafficMatchingLists(ctx, testSite)
				if len(policies)+len(lists) != 0 {
					t.Errorf("left policies %+v and lists %+v, want none", policies, lists)
				}
				wantNoPolicyRecords(t, store)
			})
		}
		for _, description := range []string{"", "test"} { // the classic API stores none
			t.Run("legacy "+how+" with description "+description, func(t *testing.T) {
				ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
				m := startBanned(t, defaultManagerConfig(), ctrl, store)
				renamed := onlyRule(t, ctrl)
				renamed.Name, renamed.Description = "Block CrowdSec", description
				ctrl.SetRules(testSite, []controller.FirewallRule{renamed})
				remove(t, m, ctrl, store)
				rules, _ := ctrl.ListFirewallRules(ctx, testSite)
				groups, _ := ctrl.ListFirewallGroups(ctx, testSite)
				if len(rules)+len(groups) != 0 {
					t.Errorf("left rules %+v and groups %+v, want none", rules, groups)
				}
				wantNoPolicyRecords(t, store)
			})
		}
	}
}

// TestRecordedObjectsAreNotDeletedWithoutAListing: when the controller cannot
// say whose a recorded object is by now, nothing is deleted and the record
// stays for the next attempt.
func TestRecordedObjectsAreNotDeletedWithoutAListing(t *testing.T) {
	ctx := context.Background()
	tests := map[string]struct {
		cfg          ManagerConfig
		list, delete string
		one, all     func(m *managerImpl, id string) error
	}{
		"zone": {
			cfg: zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan"}), list: "ListZonePolicies", delete: "DeleteZonePolicy",
			one: func(m *managerImpl, id string) error {
				return m.zoneMgr.DeletePoliciesForShard(ctx, testSite, id, false, 0)
			},
			all: func(m *managerImpl, id string) error {
				return m.zoneMgr.DeletePolicies(ctx, testSite, map[string]struct{}{id: {}})
			},
		},
		"legacy": {
			cfg: defaultManagerConfig(), list: "ListFirewallRules", delete: "DeleteFirewallRule",
			one: func(m *managerImpl, id string) error {
				return m.legacyMgr.DeleteRuleForShard(ctx, testSite, id, false, 0)
			},
			all: func(m *managerImpl, id string) error {
				return m.legacyMgr.DeleteRules(ctx, testSite, map[string]struct{}{id: {}})
			},
		},
	}
	for mode, tt := range tests {
		for scope, remove := range map[string]func(*managerImpl, string) error{"one shard": tt.one, "whole site": tt.all} {
			t.Run(mode+" "+scope, func(t *testing.T) {
				ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
				m := startBanned(t, tt.cfg, ctrl, store)
				id := m.v4Mgrs[testSite].GroupIDs()[0]
				listErr := errors.New("timeout")
				ctrl.SetError(tt.list, listErr)
				if err := remove(m, id); !errors.Is(err, listErr) {
					t.Fatalf("error = %v, want the listing's", err)
				}
				if got := ctrl.Calls(tt.delete); got != 0 {
					t.Errorf("%s calls = %d, want 0", tt.delete, got)
				}
				if records, err := store.ListPolicies(); err != nil || len(records) != 1 {
					t.Fatalf("records = %+v, %v, want the one kept", records, err)
				}
				if err := remove(m, id); err != nil {
					t.Fatalf("retry: %v", err)
				}
				if got := ctrl.Calls(tt.delete); got != 1 {
					t.Errorf("%s calls after the retry = %d, want 1", tt.delete, got)
				}
				wantNoPolicyRecords(t, store)
			})
		}
	}
}

// TestTakenOverObjectsLoseTheirRecord: the record goes when the object is
// found to be the user's, even if its replacement cannot be created.
func TestTakenOverObjectsLoseTheirRecord(t *testing.T) {
	ctx := context.Background()
	t.Run("zone", func(t *testing.T) {
		ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
		m := startBanned(t, zoneManagerConfig(config.ZonePair{Src: "wan", Dst: "lan"}), ctrl, store)
		theirs := onlyPolicy(t, ctrl)
		theirs.Name, theirs.Action = "User policy", "ALLOW"
		ctrl.SetPolicies(testSite, []controller.ZonePolicy{theirs})
		ctrl.SetError("CreateZonePolicy", errors.New("timeout"))
		if _, err := m.Reconcile(ctx, []string{testSite}); err == nil {
			t.Fatal("Reconcile succeeded although the create failed")
		}
		wantNoPolicyRecords(t, store)
	})
	t.Run("legacy", func(t *testing.T) {
		ctrl, store := testutil.NewMockController(), testutil.NewMockStore()
		m := startBanned(t, defaultManagerConfig(), ctrl, store)
		theirs := onlyRule(t, ctrl)
		theirs.Name, theirs.Action = "User rule", "accept"
		ctrl.SetRules(testSite, []controller.FirewallRule{theirs})
		ctrl.SetError("CreateFirewallRule", errors.New("timeout"))
		if _, err := m.Reconcile(ctx, []string{testSite}); err == nil {
			t.Fatal("Reconcile succeeded although the create failed")
		}
		wantNoPolicyRecords(t, store)
	})
}
