package testutil_test

import (
	"errors"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
)

// Tests of retries inject one failure and expect the next call to succeed.
func TestMockStore_InjectedErrorIsReturnedOnce(t *testing.T) {
	s := testutil.NewMockStore()
	injected := errors.New("injected")
	s.SetError("BanList", injected)
	if _, err := s.BanList(); !errors.Is(err, injected) {
		t.Fatalf("first call: err = %v, want the injected error", err)
	}
	if _, err := s.BanList(); err != nil {
		t.Fatalf("second call: %v", err)
	}
}

// The database returns freshly decoded maps. The mock must return copies too,
// or code that changes a listing would pass its test by changing the store.
func TestMockStore_ListsAreCopies(t *testing.T) {
	s := testutil.NewMockStore()
	if err := testutil.PutBan(s, "192.0.2.1", time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGroup("group", storage.GroupRecord{}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicy("policy", storage.PolicyRecord{}); err != nil {
		t.Fatal(err)
	}
	bans, _ := s.BanList()
	groups, _ := s.ListGroups()
	policies, _ := s.ListPolicies()
	clear(bans)
	clear(groups)
	clear(policies)

	bans, _ = s.BanList()
	groups, _ = s.ListGroups()
	policies, _ = s.ListPolicies()
	if len(bans) != 1 || len(groups) != 1 || len(policies) != 1 {
		t.Errorf("after clearing the listings the store holds %d bans, %d groups and %d policies, want 1 of each",
			len(bans), len(groups), len(policies))
	}
}
