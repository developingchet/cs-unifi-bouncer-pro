package firewall

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

const testSite = "default"

// testNamer returns a Namer using the default templates.
func testNamer(t *testing.T) *Namer {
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

// newBboltStore creates a temporary bbolt store for the test.
func newBboltStore(t *testing.T) storage.Store {
	t.Helper()
	store, err := storage.NewBboltStore(t.TempDir(), zerolog.Nop(), 0)
	if err != nil {
		t.Fatalf("NewBboltStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// newV4ShardManager creates a new v4 ShardManager with a small capacity.
func newV4ShardManager(t *testing.T, capacity int, ctrl controller.Controller, store storage.Store) *ShardManager {
	t.Helper()
	return NewShardManager(testSite, false, capacity, testNamer(t), ctrl, store, zerolog.Nop(), 0, false, "legacy")
}

// TestEnsureShards_FirstRun verifies that lazy creation means an empty store
// does NOT create any shards. Shards are created only when IPs are added.
func TestEnsureShards_FirstRun(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// With lazy creation, no shard should be created at startup.
	if got := ctrl.Calls("CreateFirewallGroup"); got != 0 {
		t.Errorf("CreateFirewallGroup calls: got %d, want 0", got)
	}
	if len(sm.GroupIDs()) != 0 {
		t.Errorf("GroupIDs len: got %d, want 0 (lazy creation)", len(sm.GroupIDs()))
	}
}

// TestEnsureShards_FromCache verifies that when bbolt and API both know about
// an existing group, no CreateFirewallGroup call is made, and the existing
// member is reflected by Contains.
func TestEnsureShards_FromCache(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	const existingIP = "1.2.3.4"
	const existingID = "pre-existing-id"

	// Seed the bbolt cache to simulate a previously-known shard.
	groupName := "crowdsec-block-v4-0"
	if err := store.SetGroup(groupName, storage.GroupRecord{
		UnifiID: existingID,
		Site:    testSite,
		Members: []string{existingIP},
		IPv6:    false,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}

	// Seed the API with the same group so EnsureShards finds it in apiByID.
	ctrl.SetGroups(testSite, []controller.FirewallGroup{
		{ID: existingID, Name: groupName, GroupType: "address-group", GroupMembers: []string{existingIP}},
	})

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// No new shard should have been created.
	if got := ctrl.Calls("CreateFirewallGroup"); got != 0 {
		t.Errorf("CreateFirewallGroup calls: got %d, want 0", got)
	}
	if !sm.Contains(existingIP) {
		t.Errorf("Contains(%q) = false; want true", existingIP)
	}
}

// TestEnsureShards_PrefersAPIOverCache verifies that when the bbolt cache has
// one member ("old-ip") but the live API reports a different member ("new-ip"),
// the API data wins.
func TestEnsureShards_PrefersAPIOverCache(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	const existingID = "group-id-1"
	const groupName = "crowdsec-block-v4-0"

	// Seed bbolt with the stale member.
	if err := store.SetGroup(groupName, storage.GroupRecord{
		UnifiID: existingID,
		Site:    testSite,
		Members: []string{"old-ip"},
		IPv6:    false,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}

	// API has a fresher view.
	ctrl.SetGroups(testSite, []controller.FirewallGroup{
		{ID: existingID, Name: groupName, GroupType: "address-group", GroupMembers: []string{"new-ip"}},
	})

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	if !sm.Contains("new-ip") {
		t.Error("Contains(\"new-ip\") = false; want true")
	}
	if sm.Contains("old-ip") {
		t.Error("Contains(\"old-ip\") = true; want false")
	}
}

func TestEnsureShards_RecoversSparseAPIOnlyGroups(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	ctrl.SetGroups(testSite, []controller.FirewallGroup{
		{ID: "group-0", Name: "crowdsec-block-v4-0", GroupType: "address-group", GroupMembers: []string{"1.1.1.1"}},
		{ID: "group-3", Name: "crowdsec-block-v4-3", GroupType: "address-group", GroupMembers: []string{"2.2.2.2"}},
	})
	sm := newV4ShardManager(t, 1, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatal(err)
	}
	refs := sm.GroupRefs()
	if len(refs) != 2 || refs[0].Index != 0 || refs[1].Index != 3 || refs[1].ID != "group-3" {
		t.Fatalf("GroupRefs = %+v, want indices 0 and 3", refs)
	}
	if !sm.Contains("2.2.2.2") {
		t.Fatal("API-only shard member was not adopted")
	}
	if cached, err := groupRecord(store, cacheKey(testSite, "crowdsec-block-v4-3")); err != nil || cached == nil || cached.UnifiID != "group-3" {
		t.Fatalf("recovered cache = %+v, %v", cached, err)
	}
	if err := sm.AddIP(context.Background(), "3.3.3.3"); err != nil {
		t.Fatal(err)
	}
	if pending := sm.findShardByIndexLocked(sm.fam, 4); pending == nil {
		t.Fatal("overflow must allocate index 4 after sparse index 3")
	}
}

func TestEnsureShards_SameNameAcrossSites(t *testing.T) {
	ctx := context.Background()
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	name := "crowdsec-block-v4-0"
	if err := store.SetGroup(name, storage.GroupRecord{Site: "site-a", UnifiID: "group-a", Members: []string{"8.8.8.8"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateCacheKeys(store); err != nil {
		t.Fatal(err)
	}
	ctrl.SetGroups("site-a", []controller.FirewallGroup{{ID: "group-a", Name: name, GroupType: "address-group", GroupMembers: []string{"8.8.8.8"}}})
	ctrl.SetGroups("site-b", []controller.FirewallGroup{{ID: "group-b", Name: name, GroupType: "address-group", GroupMembers: []string{"9.9.9.9"}}})
	for _, tc := range []struct {
		site, id, ip string
	}{{"site-a", "group-a", "8.8.8.8"}, {"site-b", "group-b", "9.9.9.9"}} {
		sm := NewShardManager(tc.site, false, 5, testNamer(t), ctrl, store, zerolog.Nop(), 0, false, "legacy")
		if err := sm.EnsureShards(ctx); err != nil {
			t.Fatalf("%s: %v", tc.site, err)
		}
		if !sm.Contains(tc.ip) {
			t.Fatalf("%s did not load its own group", tc.site)
		}
		rec, err := groupRecord(store, cacheKey(tc.site, name))
		if err != nil || rec == nil || rec.UnifiID != tc.id {
			t.Fatalf("%s cache: %+v, %v", tc.site, rec, err)
		}
	}
	if rec, err := groupRecord(store, name); err != nil || rec != nil {
		t.Fatalf("unscoped record remains: %+v, %v", rec, err)
	}
}

func TestEnsureShards_CustomHexIndexWithoutCache(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	namer, err := NewNamer("crowdsec-block-{{.Family}}-{{printf \"%x\" .Index}}", "rule-{{.Index}}", "policy-{{.Index}}")
	if err != nil {
		t.Fatal(err)
	}
	ctrl.SetGroups(testSite, []controller.FirewallGroup{{ID: "group-a", Name: "crowdsec-block-v4-a", GroupType: "address-group", GroupMembers: []string{"8.8.8.8"}}})
	sm := NewShardManager(testSite, false, 5, namer, ctrl, store, zerolog.Nop(), 0, false, "legacy")
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatal(err)
	}
	refs := sm.GroupRefs()
	if len(refs) != 1 || refs[0].Index != 10 || refs[0].ID != "group-a" {
		t.Fatalf("custom shard not recovered: %+v", refs)
	}
}

// TestAdd_Basic verifies that adding an IP makes it findable and adds a group ID.
func TestAdd_Basic(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	_, err := sm.Add(context.Background(), "10.0.0.1")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}

	if len(sm.GroupIDs()) != 1 {
		t.Errorf("GroupIDs len: got %d, want 1", len(sm.GroupIDs()))
	}
	if !sm.Contains("10.0.0.1") {
		t.Error("Contains(\"10.0.0.1\") = false; want true")
	}
}

// TestAdd_Idempotent verifies that adding the same IP twice results in only
// one copy across the shards.
func TestAdd_Idempotent(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	_, _ = sm.Add(context.Background(), "10.0.0.1")
	_, _ = sm.Add(context.Background(), "10.0.0.1")

	members := shardMembers(sm)
	count := 0
	for _, m := range members {
		if m == "10.0.0.1" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("shards hold %d copies of 10.0.0.1; want 1", count)
	}
}

// TestAdd_NewShardOnOverflow verifies that adding capacity+1 IPs causes a
// second shard to be created. With lazy creation, both shards are created
// during FlushDirty (total 2 CreateFirewallGroup calls).
func TestAdd_NewShardOnOverflow(t *testing.T) {
	const capacity = 3
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, capacity, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// Fill first shard to capacity, then add one more.
	for i := 0; i <= capacity; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		if _, err := sm.Add(context.Background(), ip); err != nil {
			t.Fatalf("Add(%s): %v", ip, err)
		}
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}

	if got := ctrl.Calls("CreateFirewallGroup"); got != 2 {
		t.Errorf("CreateFirewallGroup calls: got %d, want 2", got)
	}
	if len(sm.GroupIDs()) != 2 {
		t.Errorf("GroupIDs len: got %d, want 2", len(sm.GroupIDs()))
	}
}

// TestRemove_Basic verifies that adding and then removing an IP causes Contains
// to return false.
func TestRemove_Basic(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	if _, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := sm.Remove(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	if sm.Contains("10.0.0.1") {
		t.Error("Contains(\"10.0.0.1\") = true after Remove; want false")
	}
}

// TestRemove_Idempotent verifies that removing an IP not present does not error
// and does not panic.
func TestRemove_Idempotent(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	if err := sm.Remove(context.Background(), "192.168.1.1"); err != nil {
		t.Fatalf("Remove of missing IP returned error: %v", err)
	}
}

// TestFlushDirty_UpdatesAPI verifies that after adding an IP, FlushDirty
// calls UpdateFirewallGroup exactly once.
func TestFlushDirty_UpdatesAPI(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	if _, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}

	if got := ctrl.Calls("UpdateFirewallGroup"); got != 1 {
		t.Errorf("UpdateFirewallGroup calls: got %d, want 1", got)
	}
}

// TestFlushDirty_SkipsClean verifies that FlushDirty does not call
// UpdateFirewallGroup when no changes have been made.
func TestFlushDirty_SkipsClean(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}

	if got := ctrl.Calls("UpdateFirewallGroup"); got != 0 {
		t.Errorf("UpdateFirewallGroup calls: got %d, want 0", got)
	}
}

// TestFlushDirty_APIError verifies that when UpdateFirewallGroup returns an
// error, FlushDirty propagates it.
func TestFlushDirty_APIError(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	if _, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Add: %v", err)
	}

	ctrl.SetError("UpdateFirewallGroup", fmt.Errorf("api unavailable"))
	err := sm.FlushDirty(context.Background())
	if err == nil {
		t.Error("FlushDirty: expected error from UpdateFirewallGroup, got nil")
	}
}

// TestAdd_KeepsEveryMemberAcrossShards verifies that bans that overflow into a
// second shard are each held by exactly one shard.
func TestAdd_KeepsEveryMemberAcrossShards(t *testing.T) {
	const capacity = 2
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, capacity, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	ips := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	for _, ip := range ips {
		if _, err := sm.Add(context.Background(), ip); err != nil {
			t.Fatalf("Add(%s): %v", ip, err)
		}
	}

	members := shardMembers(sm)
	if len(members) != len(ips) {
		t.Errorf("members across shards: got %d, want %d", len(members), len(ips))
	}

	memberSet := make(map[string]struct{}, len(members))
	for _, m := range members {
		memberSet[m] = struct{}{}
	}
	for _, ip := range ips {
		if _, ok := memberSet[ip]; !ok {
			t.Errorf("no shard holds %q", ip)
		}
	}
}

// TestGroupIDs verifies that GroupIDs returns the UniFi IDs of all shards.
func TestGroupIDs(t *testing.T) {
	const capacity = 2
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, capacity, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// Force a second shard by overflowing the first.
	for i := 0; i <= capacity; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		if _, err := sm.Add(context.Background(), ip); err != nil {
			t.Fatalf("Add(%s): %v", ip, err)
		}
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}

	ids := sm.GroupIDs()
	if len(ids) != 2 {
		t.Errorf("GroupIDs len: got %d, want 2", len(ids))
	}
	for i, id := range ids {
		if id == "" {
			t.Errorf("GroupIDs[%d] is empty string", i)
		}
	}
}

// TestConcurrentAddRemove verifies that concurrent Add and Remove calls do not
// cause data races. Run with -race to exercise the mutex paths.
func TestConcurrentAddRemove(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping concurrent test in short mode")
	}

	const goroutines = 20
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, 100, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(goroutines * 2)

	for i := 0; i < goroutines; i++ {
		ip := fmt.Sprintf("10.1.%d.%d", i/256, i%256)
		go func(ip string) {
			defer wg.Done()
			_, _ = sm.Add(context.Background(), ip)
		}(ip)
		go func(ip string) {
			defer wg.Done()
			_ = sm.Remove(context.Background(), ip)
		}(ip)
	}

	wg.Wait()
}

// TestAdd_NewShardOnOverflow_ReturnsNewIdx verifies that when a new shard is
// created on overflow, Add returns the correct newShardIdx (>= 0).
// With lazy creation, the first IP creates shard 0 (newIdx = 0).
func TestAdd_NewShardOnOverflow_ReturnsNewIdx(t *testing.T) {
	const capacity = 2
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newV4ShardManager(t, capacity, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// With lazy creation, first IP creates shard 0 (newIdx = 0).
	ip := fmt.Sprintf("10.0.0.%d", 1)
	newIdx, err := sm.Add(context.Background(), ip)
	if err != nil {
		t.Fatalf("Add(%s): %v", ip, err)
	}
	if newIdx != 0 {
		t.Errorf("Add(%s): newShardIdx = %d; want 0 (first shard created)", ip, newIdx)
	}

	// Fill first shard to capacity — newShardIdx should be -1 for remaining IPs.
	for i := 1; i < capacity; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		newIdx, err := sm.Add(context.Background(), ip)
		if err != nil {
			t.Fatalf("Add(%s): %v", ip, err)
		}
		if newIdx != -1 {
			t.Errorf("Add(%s): newShardIdx = %d; want -1 (no new shard)", ip, newIdx)
		}
	}

	// One more IP forces a new shard — newShardIdx should be 1.
	overflowIdx, err := sm.Add(context.Background(), "10.0.0.99")
	if err != nil {
		t.Fatalf("Add overflow IP: %v", err)
	}
	if overflowIdx != 1 {
		t.Errorf("Add overflow: newShardIdx = %d; want 1", overflowIdx)
	}
}

// TestPrunableTail verifies that PrunableTail offers the last shard only when
// it is Active and empty, shard 0 included.
func TestPrunableTail(t *testing.T) {
	t.Run("emptied shard 0 prunable", func(t *testing.T) {
		ctx := context.Background()
		ctrl := testutil.NewMockController()
		store := newBboltStore(t)
		sm := newV4ShardManager(t, 5, ctrl, store)
		if err := sm.EnsureShards(ctx); err != nil {
			t.Fatalf("EnsureShards: %v", err)
		}
		if _, _, ok := sm.PrunableTail(); ok {
			t.Error("PrunableTail: got ok=true with no shard")
		}
		if _, err := sm.Add(ctx, "10.0.0.1"); err != nil {
			t.Fatalf("Add: %v", err)
		}
		if err := sm.FlushDirty(ctx); err != nil {
			t.Fatalf("FlushDirty: %v", err)
		}
		if _, _, ok := sm.PrunableTail(); ok {
			t.Error("PrunableTail: got ok=true for shard 0 holding a ban")
		}
		if err := sm.Remove(ctx, "10.0.0.1"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		_, idx, ok := sm.PrunableTail()
		if !ok || idx != 0 {
			t.Errorf("PrunableTail after the last unban: idx=%d ok=%v, want 0 true", idx, ok)
		}
	})

	t.Run("last shard with members not prunable", func(t *testing.T) {
		ctrl := testutil.NewMockController()
		store := newBboltStore(t)
		sm := newV4ShardManager(t, 1, ctrl, store) // capacity=1 forces overflow quickly
		if err := sm.EnsureShards(context.Background()); err != nil {
			t.Fatalf("EnsureShards: %v", err)
		}
		// Create two shards, both with IPs
		if _, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
			t.Fatalf("Add: %v", err)
		}
		if _, err := sm.Add(context.Background(), "10.0.0.2"); err != nil {
			t.Fatalf("Add: %v", err)
		}
		_, _, ok := sm.PrunableTail()
		if ok {
			t.Error("PrunableTail: got ok=true when last shard has members; want false")
		}
	})

	t.Run("empty last shard prunable", func(t *testing.T) {
		ctrl := testutil.NewMockController()
		store := newBboltStore(t)
		sm := newV4ShardManager(t, 1, ctrl, store)
		if err := sm.EnsureShards(context.Background()); err != nil {
			t.Fatalf("EnsureShards: %v", err)
		}
		// Add two IPs to overflow into shard 1, flush to make both Active,
		// then remove the overflow IP leaving shard 1 empty and prunable.
		if _, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
			t.Fatalf("Add shard0: %v", err)
		}
		if _, err := sm.Add(context.Background(), "10.0.0.2"); err != nil {
			t.Fatalf("Add shard1 overflow: %v", err)
		}
		if err := sm.FlushDirty(context.Background()); err != nil {
			t.Fatalf("FlushDirty: %v", err)
		}
		if err := sm.Remove(context.Background(), "10.0.0.2"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		// Now shard 1 is empty and there are 2 shards → prunable
		_, shardIdx, ok := sm.PrunableTail()
		if !ok {
			t.Error("PrunableTail: got ok=false for empty last shard with 2 shards; want true")
		}
		if shardIdx != 1 {
			t.Errorf("PrunableTail: shardIdx = %d; want 1", shardIdx)
		}
	})
}

// TestRemoveDeleted verifies that removing a pruned shard shrinks the shard
// slice and deletes its group record from bbolt.
func TestRemoveDeleted(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)
	sm := newV4ShardManager(t, 1, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// Create two shards via overflow, flush to make both Active, then empty shard 1.
	if _, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Add shard0: %v", err)
	}
	if _, err := sm.Add(context.Background(), "10.0.0.2"); err != nil {
		t.Fatalf("Add shard1: %v", err)
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}
	if err := sm.Remove(context.Background(), "10.0.0.2"); err != nil {
		t.Fatalf("Remove shard1 IP: %v", err)
	}

	if got := len(sm.GroupIDs()); got != 2 {
		t.Fatalf("expected 2 shards before the removal; got %d", got)
	}

	id, idx, ok := sm.PrunableTail()
	if !ok || idx != 1 {
		t.Fatalf("PrunableTail = %d, %v; want shard 1", idx, ok)
	}
	if err := sm.removeDeleted(id, idx); err != nil {
		t.Fatalf("removeDeleted: %v", err)
	}

	if got := len(sm.GroupIDs()); got != 1 {
		t.Errorf("expected 1 shard after the removal; got %d", got)
	}
	if rec, err := groupRecord(store, cacheKey(testSite, "crowdsec-block-v4-1")); err != nil || rec != nil {
		t.Errorf("record of the removed shard = %+v, %v; want none", rec, err)
	}
}

// newZoneV4ShardManager creates a new v4 ShardManager in zone mode.
func newZoneV4ShardManager(t *testing.T, capacity int, ctrl controller.Controller, store storage.Store) *ShardManager {
	t.Helper()
	return NewShardManager(testSite, false, capacity, testNamer(t), ctrl, store, zerolog.Nop(), 0, false, "zone")
}

// TestCreateShard_SendsNonEmptyItems verifies that TML creation always
// sends at least one item (API constraint: items must not be empty).
// With lazy creation, a shard is created when the first IP is added.
func TestCreateShard_SendsNonEmptyItems(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newZoneV4ShardManager(t, 5, ctrl, store)

	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// With lazy creation, no shard is created at startup
	if got := ctrl.Calls("CreateTrafficMatchingList"); got != 0 {
		t.Errorf("CreateTrafficMatchingList calls after EnsureShards: got %d, want 0", got)
	}

	// Add an IP to trigger shard creation (in Pending state)
	if newIdx, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Add: %v", err)
	} else if newIdx != 0 {
		t.Errorf("Add: newIdx = %d, want 0", newIdx)
	}

	// FlushDirty triggers the Pending→Active transition, which creates the TML
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}

	// Verify that CreateTrafficMatchingList was called during FlushDirty
	if got := ctrl.Calls("CreateTrafficMatchingList"); got != 1 {
		t.Errorf("CreateTrafficMatchingList calls after FlushDirty: got %d, want 1", got)
	}

	// Verify the TML was created with a valid ID
	if len(sm.GroupIDs()) != 1 {
		t.Errorf("GroupIDs len: got %d, want 1", len(sm.GroupIDs()))
	}
	if sm.GroupIDs()[0] == "" {
		t.Error("Shard ID should not be empty")
	}
}

func TestPendingShardRetriesUpdateWithoutRecreating(t *testing.T) {
	ctrl := testutil.NewMockController()
	sm := newZoneV4ShardManager(t, 5, ctrl, newBboltStore(t))
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}
	if _, err := sm.Add(context.Background(), "198.51.100.41"); err != nil {
		t.Fatalf("Add: %v", err)
	}

	ctrl.SetError("UpdateTrafficMatchingList", fmt.Errorf("temporary update failure"))
	if err := sm.FlushDirty(context.Background()); err == nil {
		t.Fatal("expected first update to fail")
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("retry FlushDirty: %v", err)
	}
	if got := ctrl.Calls("CreateTrafficMatchingList"); got != 1 {
		t.Errorf("CreateTrafficMatchingList calls: got %d, want 1", got)
	}
	if got := ctrl.Calls("UpdateTrafficMatchingList"); got != 2 {
		t.Errorf("UpdateTrafficMatchingList calls: got %d, want 2", got)
	}
	if refs := sm.GroupRefs(); len(refs) != 1 || refs[0].ID == "" {
		t.Errorf("active groups after retry: got %+v, want one group with an ID", refs)
	}
}

func TestActivationFailureRetriesWithoutRewritingGroup(t *testing.T) {
	ctrl := testutil.NewMockController()
	sm := newZoneV4ShardManager(t, 5, ctrl, newBboltStore(t))
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}
	if _, err := sm.Add(context.Background(), "198.51.100.42"); err != nil {
		t.Fatalf("Add: %v", err)
	}

	attempts := 0
	sm.SetActivationCallback(func(context.Context, int, string) error {
		attempts++
		if attempts == 1 {
			return fmt.Errorf("policy creation failed")
		}
		return nil
	})
	if err := sm.FlushDirty(context.Background()); err == nil {
		t.Fatal("expected policy creation failure")
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("retry FlushDirty: %v", err)
	}
	if attempts != 2 {
		t.Errorf("activation attempts: got %d, want 2", attempts)
	}
	if got := ctrl.Calls("CreateTrafficMatchingList"); got != 1 {
		t.Errorf("CreateTrafficMatchingList calls: got %d, want 1", got)
	}
	if got := ctrl.Calls("UpdateTrafficMatchingList"); got != 1 {
		t.Errorf("UpdateTrafficMatchingList calls: got %d, want 1", got)
	}
}

// TestSyncShard_SendsPlaceholderWhenEmpty verifies that syncShard sends
// the RFC 5737 placeholder instead of an empty items array when all bans
// have expired (UniFi API rejects empty items on both create and update).
func TestSyncShard_SendsPlaceholderWhenEmpty(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	sm := newZoneV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// Add an IP and flush to transition the shard to Active.
	if newIdx, err := sm.Add(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("Add: %v", err)
	} else if newIdx != 0 {
		t.Errorf("Add: newIdx = %d, want 0", newIdx)
	}
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty (create Active shard): %v", err)
	}

	// Mark the shard as dirty with empty IPs (simulating all bans expired).
	// Replace marks dirty internally, so just call Replace with empty slice.
	sm.mu.Lock()
	sm.fam.Shards[0].IPs.Replace([]string{}) // empty set marks dirty
	sm.mu.Unlock()

	beforeFlush := ctrl.Calls("UpdateTrafficMatchingList")

	// syncShard is unexported, so we drive it through the public FlushDirty API
	// which will sync all dirty shards.
	if err := sm.FlushDirty(context.Background()); err != nil {
		t.Fatalf("FlushDirty: %v", err)
	}

	// Verify UpdateTrafficMatchingList was called exactly once more (sending placeholder).
	if got := ctrl.Calls("UpdateTrafficMatchingList") - beforeFlush; got != 1 {
		t.Errorf("UpdateTrafficMatchingList calls: got %d, want 1", got)
	}
	if err := sm.saveShardRecords(); err != nil {
		t.Fatalf("saveShardRecords: %v", err)
	}
	rec, err := groupRecord(store, cacheKey(testSite, "crowdsec-block-v4-0"))
	if err != nil || rec == nil || len(rec.Members) != 0 {
		t.Fatalf("placeholder leaked into cache: %+v, %v", rec, err)
	}
}

// TestEnsureShards_FiltersPlaceholder verifies that the RFC 5737 placeholder
// is not loaded into the in-memory IPSet during startup reconcile.
func TestEnsureShards_FiltersPlaceholder(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	const groupName = "crowdsec-block-v4-0"
	const tmlID = "tml-uuid-12345"

	// Seed bbolt with empty members (placeholder would be stripped anyway)
	if err := store.SetGroup(groupName, storage.GroupRecord{
		UnifiID: tmlID,
		Site:    testSite,
		Members: []string{},
		IPv6:    false,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}

	// Seed API with a TML containing only the placeholder (simulating what UniFi API returns)
	ctrl.SetTMLs(testSite, []controller.TrafficMatchingList{
		{
			ID:   tmlID,
			Name: groupName,
			Type: "IPV4_ADDRESSES",
			Items: []controller.TrafficMatchingListItem{
				{Value: TMLPlaceholderV4}, // Only placeholder
			},
		},
	})

	sm := newZoneV4ShardManager(t, 5, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// A TML whose only member is the RFC 5737 placeholder is treated as an orphan:
	// the placeholder is stripped and, with zero real members, the shard is not
	// loaded into the active shard slice (it will be cleaned up separately).
	if got := len(sm.fam.Shards); got != 0 {
		t.Errorf("Shards len: got %d, want 0 (placeholder-only TML should not be loaded as a shard)", got)
	}
}

// --- State-divergence resilience tests ---------------------------------------

// TestSyncShard_PutNotFound_ResetsToPending verifies that when an UpdateFirewallGroup
// call returns ErrNotFound (404), syncShard resets the shard to Pending state with
// an empty ID and clears the bbolt record, so the shard will be re-created on the
// next flush cycle.
func TestSyncShard_PutNotFound_ResetsToPending(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	const shardID = "shard-id-1"
	const shardName = "crowdsec-block-v4-0"

	// Seed the API and bbolt with an existing Active group.
	ctrl.SetGroups(testSite, []controller.FirewallGroup{
		{ID: shardID, Name: shardName, GroupType: "address-group", GroupMembers: []string{"10.0.0.1"}},
	})
	if err := store.SetGroup(shardName, storage.GroupRecord{
		UnifiID: shardID, Site: testSite, Members: []string{"10.0.0.1"}, IPv6: false,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}

	sm := newV4ShardManager(t, 100, ctrl, store)
	if err := sm.EnsureShards(context.Background()); err != nil {
		t.Fatalf("EnsureShards: %v", err)
	}

	// Verify we loaded an Active shard.
	sm.mu.RLock()
	family := sm.fam
	if len(family.Shards) != 1 || family.Shards[0].State != ShardStateActive {
		sm.mu.RUnlock()
		t.Fatalf("expected 1 Active shard after EnsureShards")
	}
	sm.mu.RUnlock()

	// Add a new IP to make the shard dirty.
	if _, err := sm.Add(context.Background(), "10.0.0.2"); err != nil {
		t.Fatalf("Add: %v", err)
	}

	// The group is deleted outside the bouncer, so the next update returns 404.
	ctrl.SetGroups(testSite, nil)
	ctrl.SetError("UpdateFirewallGroup", &controller.ErrNotFound{URL: "/api/groups/" + shardID})

	// syncAllFamilies should return nil (404 is handled gracefully).
	if err := sm.syncAllFamilies(context.Background()); !errors.Is(err, ErrSyncDeferred) {
		t.Fatalf("syncAllFamilies: expected deferred on 404, got: %v", err)
	}

	// Shard must now be Pending with an empty ID.
	sm.mu.RLock()
	family = sm.fam
	gotState := family.Shards[0].State
	gotID := family.Shards[0].ID
	sm.mu.RUnlock()

	if gotState != ShardStatePending {
		t.Errorf("shard state: got %v, want ShardStatePending", gotState)
	}
	if gotID != "" {
		t.Errorf("shard ID: got %q, want empty", gotID)
	}

	// bbolt record must have empty UnifiID.
	rec, err := groupRecord(store, cacheKey(testSite, shardName))
	if err != nil {
		t.Fatalf("group record: %v", err)
	}
	if rec != nil && rec.UnifiID != "" {
		t.Errorf("bbolt UnifiID: got %q, want empty", rec.UnifiID)
	}
}

// TestDoCreateUniFiGroup_Conflict_ZoneMode verifies that when CreateTrafficMatchingList
// returns ErrConflict (409), doCreateUniFiGroup recovers the existing TML ID via
// ListTrafficMatchingLists instead of propagating the error.
func TestDoCreateUniFiGroup_Conflict_ZoneMode(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	const shardName = "crowdsec-block-v4-0"
	const existingID = "existing-tml-id"

	// Preset an existing TML in the mock API.
	ctrl.SetTMLs(testSite, []controller.TrafficMatchingList{
		{ID: existingID, Name: shardName, Type: "IPV4_ADDRESSES"},
	})

	// Inject 409 on the create call.
	ctrl.SetError("CreateTrafficMatchingList", &controller.ErrConflict{Msg: "already exists"})

	sm := newZoneV4ShardManager(t, 100, ctrl, store)

	id, err := sm.doCreateUniFiGroup(context.Background(), shardName)
	if err != nil {
		t.Fatalf("doCreateUniFiGroup: expected nil on 409 with existing TML, got: %v", err)
	}
	if id != existingID {
		t.Errorf("recovered ID: got %q, want %q", id, existingID)
	}
	if got := ctrl.Calls("ListTrafficMatchingLists"); got != 1 {
		t.Errorf("ListTrafficMatchingLists calls: got %d, want 1", got)
	}
}

// TestDoCreateUniFiGroup_Conflict_LegacyMode verifies that when CreateFirewallGroup
// returns ErrConflict (409), doCreateUniFiGroup recovers the existing group ID via
// ListFirewallGroups instead of propagating the error.
func TestDoCreateUniFiGroup_Conflict_LegacyMode(t *testing.T) {
	ctrl := testutil.NewMockController()
	store := newBboltStore(t)

	const shardName = "crowdsec-block-v4-0"
	const existingID = "existing-group-id"

	// Preset an existing group in the mock API.
	ctrl.SetGroups(testSite, []controller.FirewallGroup{
		{ID: existingID, Name: shardName, GroupType: "address-group", GroupMembers: []string{}},
	})

	// Inject 409 on the create call.
	ctrl.SetError("CreateFirewallGroup", &controller.ErrConflict{Msg: "already exists"})

	sm := newV4ShardManager(t, 100, ctrl, store)

	id, err := sm.doCreateUniFiGroup(context.Background(), shardName)
	if err != nil {
		t.Fatalf("doCreateUniFiGroup: expected nil on 409 with existing group, got: %v", err)
	}
	if id != existingID {
		t.Errorf("recovered ID: got %q, want %q", id, existingID)
	}
	if got := ctrl.Calls("ListFirewallGroups"); got != 1 {
		t.Errorf("ListFirewallGroups calls: got %d, want 1", got)
	}
}
