package banstate

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
)

func TestRepeatedClaimIsWrittenOnlyWhenItChanges(t *testing.T) {
	now := time.Now()
	stored := Claim{IP: "203.0.113.7", Source: "crowdsec:id:1", Expiry: now.Add(4 * time.Hour)}
	tests := []struct {
		name      string
		first     Claim
		change    func(*Claim)
		wantWrite bool
	}{
		{"same expiry", stored, func(*Claim) {}, false},
		{"expiry shifted by the polling delay", stored, func(c *Claim) { c.Expiry = c.Expiry.Add(20 * time.Second) }, false},
		{"longer expiry", stored, func(c *Claim) { c.Expiry = c.Expiry.Add(5 * time.Minute) }, true},
		{"shorter expiry", stored, func(c *Claim) { c.Expiry = c.Expiry.Add(-5 * time.Minute) }, true},
		{"no expiry any more", stored, func(c *Claim) { c.Expiry = time.Time{} }, true},
		{"another source", stored, func(c *Claim) { c.Source = "crowdsec:id:2" }, true},
		{"decision end added", stored, func(c *Claim) { c.DecisionEnd = now.Add(time.Hour) }, true},
		{"short ban extended by seconds",
			Claim{IP: "203.0.113.7", Source: "manual", Expiry: now.Add(30 * time.Second)},
			func(c *Claim) { c.Expiry = c.Expiry.Add(30 * time.Second) }, true},
		{"permanent ban repeated",
			Claim{IP: "203.0.113.7", Source: "manual"}, func(*Claim) {}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := testutil.NewMockStore()
			m := New(store, &recordingFirewall{}, []string{"default"}, false)
			ctx := context.Background()
			if _, err := m.ClaimBatch(ctx, []Claim{tt.first}); err != nil {
				t.Fatal(err)
			}
			before := store.Calls("BanPutMany")
			next := tt.first
			tt.change(&next)
			if _, err := m.ClaimBatch(ctx, []Claim{next}); err != nil {
				t.Fatal(err)
			}
			if wrote := store.Calls("BanPutMany") > before; wrote != tt.wantWrite {
				t.Errorf("wrote = %v, want %v", wrote, tt.wantWrite)
			}
			want := tt.first.Expiry
			if tt.wantWrite {
				want = next.Expiry
			}
			entry, err := store.BanGet(next.IP)
			if err != nil || entry == nil {
				t.Fatalf("ban not stored: %v", err)
			}
			if got := entry.Claims[next.Source]; !got.Equal(want) {
				t.Errorf("claim ends %s, want %s", got, want)
			}
		})
	}
}

// A ban the firewall did not take is applied again by the next identical claim.
func TestRepeatedClaimRetriesPendingBan(t *testing.T) {
	store := testutil.NewMockStore()
	fw := &recordingFirewall{banError: context.DeadlineExceeded}
	m := New(store, fw, []string{"default"}, false)
	claim := []Claim{{IP: "203.0.113.7", Source: "crowdsec:id:1", Expiry: time.Now().Add(time.Hour)}}
	if results, err := m.ClaimBatch(context.Background(), claim); err != nil || results[0].Err == nil {
		t.Fatalf("first claim: results %+v, err %v; want a failed ban", results, err)
	}
	fw.banError = nil
	if results, err := m.ClaimBatch(context.Background(), claim); err != nil || results[0].Err != nil {
		t.Fatalf("second claim: results %+v, err %v", results, err)
	}
	if entry, err := store.BanGet("203.0.113.7"); err != nil || entry == nil || entry.Pending {
		t.Errorf("entry = %+v (err %v), want a confirmed ban", entry, err)
	}
}

func TestClaimManyLeavesRequestsInOrder(t *testing.T) {
	m := New(testutil.NewMockStore(), &recordingFirewall{}, []string{"default"}, false)
	reqs := []ClaimRequest{{IP: "203.0.113.9"}, {IP: "203.0.113.1"}, {IP: "203.0.113.5"}}
	want := slices.Clone(reqs)
	if _, err := m.ClaimMany(context.Background(), reqs, "blocklist:feed", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reqs, want) {
		t.Errorf("requests reordered: %v", reqs)
	}
}
