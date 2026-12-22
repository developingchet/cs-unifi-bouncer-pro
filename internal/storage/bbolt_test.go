package storage

import (
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func newTestStore(t *testing.T) Store {
	t.Helper()
	dir := t.TempDir()
	s, err := NewBboltStore(dir, zerolog.Nop(), 0)
	if err != nil {
		t.Fatalf("NewBboltStore: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// putBan stores a ban on ip held by one claim ending at expiresAt.
func putBan(s Store, ip string, expiresAt time.Time, ipv6 bool) error {
	return s.BanPut(ip, BanEntry{
		RecordedAt: time.Now().UTC(),
		ExpiresAt:  expiresAt.UTC(),
		IPv6:       ipv6,
		Claims:     map[string]time.Time{"test": expiresAt.UTC()},
	})
}

func TestBanPutExistsDelete(t *testing.T) {
	s := newTestStore(t)

	const ip = "1.2.3.4"

	// Not there yet
	exists, err := s.BanExists(ip)
	if err != nil || exists {
		t.Fatalf("BanExists before record: err=%v, exists=%v", err, exists)
	}

	// Record it
	expires := time.Now().Add(24 * time.Hour)
	if err := putBan(s, ip, expires, false); err != nil {
		t.Fatalf("putBan: %v", err)
	}

	// Now exists
	exists, err = s.BanExists(ip)
	if err != nil || !exists {
		t.Fatalf("BanExists after record: err=%v, exists=%v", err, exists)
	}

	// BanList
	list, err := s.BanList()
	if err != nil {
		t.Fatalf("BanList: %v", err)
	}
	entry, ok := list[ip]
	if !ok {
		t.Fatal("BanList missing ip")
	}
	if entry.IPv6 {
		t.Error("expected IPv4 entry")
	}
	if entry.ExpiresAt.IsZero() {
		t.Error("ExpiresAt should be set")
	}

	// Delete
	if err := s.BanDelete(ip); err != nil {
		t.Fatalf("BanDelete: %v", err)
	}
	exists, _ = s.BanExists(ip)
	if exists {
		t.Fatal("BanExists after delete should be false")
	}
}

func TestBanCountAndKeys(t *testing.T) {
	s := newTestStore(t)
	if n, err := s.BanCount(); err != nil || n != 0 {
		t.Fatalf("BanCount of an empty store = %d, %v; want 0", n, err)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"} {
		if err := putBan(s, ip, time.Time{}, ip == "2001:db8::1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.BanDelete("192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.BanCount(); err != nil || n != 2 {
		t.Errorf("BanCount = %d, %v; want 2", n, err)
	}
	keys, err := s.BanKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Errorf("BanKeys = %v, want 2 keys", keys)
	}
	for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
		if _, ok := keys[ip]; !ok {
			t.Errorf("BanKeys is missing %s", ip)
		}
	}
}

func TestBanEntryExpiresAt(t *testing.T) {
	s := newTestStore(t)
	const ip = "5.6.7.8"
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := putBan(s, ip, expires, false); err != nil {
		t.Fatalf("putBan: %v", err)
	}
	entry, err := s.BanGet(ip)
	if err != nil || entry == nil {
		t.Fatalf("BanGet: %v, %v", entry, err)
	}
	if !entry.ExpiresAt.Equal(expires) {
		t.Fatalf("ExpiresAt = %v, want %v", entry.ExpiresAt, expires)
	}
}

func TestSetGroupStampsUpdatedAt(t *testing.T) {
	s := newTestStore(t)
	before := time.Now().Add(-time.Second)
	if err := s.SetGroup("crowdsec-block-v4-0", GroupRecord{UnifiID: "g0"}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}
	groups, err := s.ListGroups()
	rec, ok := groups["crowdsec-block-v4-0"]
	if err != nil || !ok {
		t.Fatalf("ListGroups = %+v, %v", groups, err)
	}
	if rec.UpdatedAt.Before(before) {
		t.Fatalf("UpdatedAt = %v, want a time after %v", rec.UpdatedAt, before)
	}
}

func TestConcurrentBanAccess(t *testing.T) {
	s := newTestStore(t)
	var wg sync.WaitGroup
	n := 8
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := "192.0.2." + string(rune('0'+id))
			_ = putBan(s, ip, time.Now().Add(time.Hour), false)
			_, _ = s.BanExists(ip)
			_ = s.BanDelete(ip)
		}(i)
	}
	wg.Wait()
}

func TestSizeBytes(t *testing.T) {
	s := newTestStore(t)
	size, err := s.SizeBytes()
	if err != nil {
		t.Fatal(err)
	}
	if size == 0 {
		t.Error("expected non-zero db size")
	}
}

func TestGroupCRUD(t *testing.T) {
	s := newTestStore(t)
	rec := GroupRecord{
		UnifiID:   "abc123",
		Site:      "default",
		Members:   []string{"1.2.3.4", "5.6.7.8"},
		IPv6:      false,
		UpdatedAt: time.Now(),
	}
	if err := s.SetGroup("crowdsec-block-v4-0", rec); err != nil {
		t.Fatal(err)
	}
	groups, err := s.ListGroups()
	got, ok := groups["crowdsec-block-v4-0"]
	if err != nil || !ok {
		t.Fatalf("ListGroups = %+v, %v", groups, err)
	}
	if got.UnifiID != rec.UnifiID {
		t.Errorf("UnifiID mismatch: got %s want %s", got.UnifiID, rec.UnifiID)
	}
	if err := s.DeleteGroup("crowdsec-block-v4-0"); err != nil {
		t.Fatal(err)
	}
	if groups, err := s.ListGroups(); err != nil || len(groups) != 0 {
		t.Errorf("groups after the delete = %+v, %v; want none", groups, err)
	}
}

func TestPolicyCRUD(t *testing.T) {
	s := newTestStore(t)
	rec := PolicyRecord{
		UnifiID: "pol123",
		Site:    "default",
		Mode:    "legacy",
	}
	if err := s.SetPolicy("crowdsec-drop-v4-0", rec); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetPolicy("crowdsec-drop-v4-0")
	if err != nil || got == nil {
		t.Fatalf("GetPolicy: err=%v, got=%v", err, got)
	}
	if got.UnifiID != rec.UnifiID {
		t.Errorf("UnifiID mismatch: got %s want %s", got.UnifiID, rec.UnifiID)
	}
	if err := s.DeletePolicy("crowdsec-drop-v4-0"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetPolicy("crowdsec-drop-v4-0")
	if got != nil {
		t.Error("policy should be deleted")
	}
}

// TestListGroups verifies ListGroups returns all stored groups.
func TestListGroups(t *testing.T) {
	s := newTestStore(t)
	_ = s.SetGroup("g1", GroupRecord{UnifiID: "id1", Site: "a"})
	_ = s.SetGroup("g2", GroupRecord{UnifiID: "id2", Site: "b"})
	groups, err := s.ListGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Errorf("expected 2 groups, got %d", len(groups))
	}
}

// TestListPolicies verifies that ListPolicies returns all stored policy records.
func TestListPolicies(t *testing.T) {
	s := newTestStore(t)
	policies := map[string]PolicyRecord{
		"crowdsec-drop-v4-0": {UnifiID: "pol1", Site: "default", Mode: "legacy"},
		"crowdsec-drop-v4-1": {UnifiID: "pol2", Site: "default", Mode: "legacy"},
		"crowdsec-drop-v6-0": {UnifiID: "pol3", Site: "default", Mode: "zone"},
	}
	for k, v := range policies {
		if err := s.SetPolicy(k, v); err != nil {
			t.Fatalf("SetPolicy(%q): %v", k, err)
		}
	}
	got, err := s.ListPolicies()
	if err != nil {
		t.Fatalf("ListPolicies: %v", err)
	}
	if len(got) != 3 {
		t.Errorf("expected 3 policies, got %d", len(got))
	}
	for k, want := range policies {
		rec, ok := got[k]
		if !ok {
			t.Errorf("missing policy %q", k)
			continue
		}
		if rec.UnifiID != want.UnifiID {
			t.Errorf("policy %q: UnifiID got %q, want %q", k, rec.UnifiID, want.UnifiID)
		}
	}
}

// ---- Event history tests ---------------------------------------------------

func TestBbolt_RecordEvent_And_ListEvents(t *testing.T) {
	s := newTestStore(t)
	events := []EventEntry{
		{Action: "ban", Origin: "crowdsec", Scenario: "ssh-bf", IP: "1.1.1.1", RecordedAt: time.Now()},
		{Action: "ban", Origin: "CAPI", Scenario: "http-scan", IP: "2.2.2.2", RecordedAt: time.Now()},
		{Action: "unban", IP: "1.1.1.1", RecordedAt: time.Now()},
	}
	for _, e := range events {
		if err := s.RecordEvent(e); err != nil {
			t.Fatalf("RecordEvent: %v", err)
		}
	}
	got, err := s.ListEvents(0)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 events, got %d", len(got))
	}
	// ListEvents returns newest first
	if got[0].Action != "unban" {
		t.Errorf("first (newest) event should be unban, got %q", got[0].Action)
	}
	if got[2].Action != "ban" || got[2].IP != "1.1.1.1" {
		t.Errorf("last (oldest) event should be ban for 1.1.1.1, got action=%q ip=%q", got[2].Action, got[2].IP)
	}
}

func TestBbolt_ListEventsForIP(t *testing.T) {
	s := newTestStore(t)
	_ = s.RecordEvent(EventEntry{Action: "ban", IP: "1.1.1.1", RecordedAt: time.Now()})
	_ = s.RecordEvent(EventEntry{Action: "ban", IP: "2.2.2.2", RecordedAt: time.Now()})
	_ = s.RecordEvent(EventEntry{Action: "unban", IP: "1.1.1.1", RecordedAt: time.Now()})

	got, err := s.ListEventsForIP("1.1.1.1", 0)
	if err != nil {
		t.Fatalf("ListEventsForIP: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 events for 1.1.1.1, got %d", len(got))
	}
	// newest first
	if got[0].Action != "unban" {
		t.Errorf("first event should be unban, got %q", got[0].Action)
	}

	got2, err := s.ListEventsForIP("2.2.2.2", 0)
	if err != nil {
		t.Fatalf("ListEventsForIP 2.2.2.2: %v", err)
	}
	if len(got2) != 1 {
		t.Fatalf("expected 1 event for 2.2.2.2, got %d", len(got2))
	}
}

func TestBbolt_EventRingBuffer(t *testing.T) {
	dir := t.TempDir()
	s, err := NewBboltStore(dir, zerolog.Nop(), 5) // tiny cap of 5
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Insert 10 events — only the last 5 should remain
	for i := 0; i < 10; i++ {
		_ = s.RecordEvent(EventEntry{
			Action:     "ban",
			IP:         "1.2.3.4",
			RecordedAt: time.Now(),
		})
	}
	got, err := s.ListEvents(0)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(got) != 5 {
		t.Errorf("ring buffer: expected 5 events, got %d", len(got))
	}
}

// A batch keeps its order and the ring-buffer cap, also when the batch alone
// is larger than the cap.
func TestBbolt_RecordEvents(t *testing.T) {
	s, err := NewBboltStore(t.TempDir(), zerolog.Nop(), 5)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.RecordEvent(EventEntry{Action: "ban", IP: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordEvents(nil); err != nil {
		t.Fatalf("RecordEvents(nil): %v", err)
	}
	batch := make([]EventEntry, 7)
	for i := range batch {
		batch[i] = EventEntry{Action: "ban", IP: fmt.Sprintf("198.51.100.%d", i)}
	}
	if err := s.RecordEvents(batch); err != nil {
		t.Fatalf("RecordEvents: %v", err)
	}
	got, err := s.ListEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	var ips []string
	for _, e := range got {
		ips = append(ips, e.IP)
	}
	want := []string{"198.51.100.6", "198.51.100.5", "198.51.100.4", "198.51.100.3", "198.51.100.2"}
	if !slices.Equal(ips, want) {
		t.Fatalf("events newest first = %v, want %v", ips, want)
	}
}

// Lowering HISTORY_MAX_EVENTS on an existing database trims the whole excess
// on the next write, not every other stale entry.
func TestBbolt_EventRingBufferShrink(t *testing.T) {
	dir := t.TempDir()
	s, err := NewBboltStore(dir, zerolog.Nop(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := s.RecordEvent(EventEntry{Action: "ban", IP: "1.2.3.4", RecordedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = NewBboltStore(dir, zerolog.Nop(), 5)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.RecordEvent(EventEntry{Action: "ban", IP: "5.6.7.8", RecordedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListEvents(0)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(got) != 5 || got[0].IP != "5.6.7.8" {
		t.Fatalf("events = %d (newest %+v), want 5 ending with the new one", len(got), got[0])
	}
}

func TestBbolt_ListEvents_Limit(t *testing.T) {
	s := newTestStore(t)
	for i := 0; i < 10; i++ {
		_ = s.RecordEvent(EventEntry{Action: "ban", IP: "1.2.3.4", RecordedAt: time.Now()})
	}
	got, err := s.ListEvents(3)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(got) != 3 {
		t.Errorf("expected 3 events with limit=3, got %d", len(got))
	}
}

// Ensure bbolt file is actually created on disk.
func TestFileCreated(t *testing.T) {
	dir := t.TempDir()
	s, err := NewBboltStore(dir, zerolog.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := os.Stat(dir + "/bouncer.db"); err != nil {
		t.Errorf("db file not created: %v", err)
	}
}
