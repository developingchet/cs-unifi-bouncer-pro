package banstate

import (
	"context"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
)

func TestOutlives(t *testing.T) {
	end := time.Now().Add(4 * time.Hour)
	entry := storage.BanEntry{DecisionEnds: map[string]time.Time{"crowdsec:id:1": end}}
	tests := []struct {
		name    string
		source  string
		endedAt time.Time
		want    bool
	}{
		{"ran out", "crowdsec:id:1", end, true},
		{"reported after its end", "crowdsec:id:1", end.Add(time.Hour), true},
		{"ran out, rounded down", "crowdsec:id:1", end.Add(-2 * time.Second), true},
		{"ended early", "crowdsec:id:1", end.Add(-2 * time.Minute), false},
		{"end not reported", "crowdsec:id:1", time.Time{}, false},
		{"claim that ends with its decision", "crowdsec:id:2", end, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Outlives(entry, tt.source, tt.endedAt); got != tt.want {
				t.Errorf("Outlives = %v, want %v", got, tt.want)
			}
		})
	}
}

// The recorded end of a decision goes with its claim, and a claim renewed
// without one ends with its decision again.
func TestDecisionEndFollowsItsClaim(t *testing.T) {
	const ip, first, second = "203.0.113.9", "crowdsec:id:1", "crowdsec:id:2"
	ctx := context.Background()
	store := testutil.NewMockStore()
	m := New(store, newFailingSiteFirewall(), []string{"default"}, false)
	now := time.Now().UTC()
	claim := func(source string, decisionEnd time.Time) {
		t.Helper()
		_, err := m.ClaimBatch(ctx, []Claim{{IP: ip, Source: source, Expiry: now.Add(168 * time.Hour), DecisionEnd: decisionEnd}})
		if err != nil {
			t.Fatal(err)
		}
	}
	wantEnds := func(want ...string) {
		t.Helper()
		entry, err := store.BanGet(ip)
		if err != nil || entry == nil {
			t.Fatalf("BanGet = %v, %v", entry, err)
		}
		if len(entry.DecisionEnds) != len(want) {
			t.Fatalf("decision ends = %v, want those of %v", entry.DecisionEnds, want)
		}
		for _, source := range want {
			if _, ok := entry.DecisionEnds[source]; !ok {
				t.Fatalf("decision ends = %v, want those of %v", entry.DecisionEnds, want)
			}
		}
	}

	claim(first, now.Add(time.Hour))
	claim(second, now.Add(2*time.Hour))
	wantEnds(first, second)

	if _, err := m.ReleaseBatch(ctx, []ReleaseRequest{{IP: ip, Source: first, EndedAt: now}}, false); err != nil {
		t.Fatal(err)
	}
	wantEnds(second)

	claim(second, time.Time{})
	wantEnds()
}
