package blocklist

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
)

func TestIPv4Coverage(t *testing.T) {
	tests := []struct {
		name    string
		entries []string
		want    float64
	}{
		{"nothing", nil, 0},
		{"one /8", []string{"64.0.0.0/8"}, 1.0 / 256},
		{"nested ranges count once", []string{"64.1.0.0/16", "64.0.0.0/8", "64.255.0.1"}, 1.0 / 256},
		{"adjacent ranges add up", []string{"65.0.0.0/8", "64.0.0.0/8"}, 2.0 / 256},
		{"single addresses", []string{"198.51.100.1", "198.51.100.2"}, 2.0 / (1 << 32)},
		{"last address", []string{"255.255.255.255", "255.0.0.0/8"}, 1.0 / 256},
		{"IPv6 is not counted", []string{"2a0b::/32"}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries := make([]banstate.ClaimRequest, 0, len(tt.entries))
			for _, ip := range tt.entries {
				entries = append(entries, banstate.ClaimRequest{IP: ip, IPv6: strings.Contains(ip, ":")})
			}
			if got := ipv4Coverage(entries); got != tt.want {
				t.Errorf("ipv4Coverage = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFetchFeed_CoverageLimitKeepsPreviousBans(t *testing.T) {
	var everything strings.Builder
	for i := range 256 {
		fmt.Fprintf(&everything, "%d.0.0.0/8\n", i)
	}
	var body atomic.Value
	body.Store("198.51.100.7\n")
	srv := serveBody(t, &body)

	feed := Feed{URL: srv.URL}
	mgr, store := newFeedTestManager(feed)
	if err := mgr.fetchFeed(context.Background(), feed); err != nil {
		t.Fatal(err)
	}
	body.Store(everything.String())
	var refusals []Refusal
	mgr.OnRefused = func(r Refusal) { refusals = append(refusals, r) }
	mgr.fetchAndApply(context.Background())
	if len(refusals) != 1 || refusals[0].Source != feed.sourceKey() || !strings.Contains(refusals[0].Reason, "IPv4 address space") {
		t.Fatalf("refusals = %+v, want one about the coverage", refusals)
	}
	err := mgr.fetchFeed(context.Background(), feed)
	if err == nil || !strings.Contains(err.Error(), "of the IPv4 address space") {
		t.Fatalf("err = %v, want the coverage limit", err)
	}
	bans, _ := store.BanList()
	if _, ok := bans["198.51.100.7"]; !ok || len(bans) != 1 {
		t.Fatalf("bans = %v, want only the previous one", bans)
	}

	mgr.SetMaxCoverage(100)
	if err := mgr.fetchFeed(context.Background(), feed); err != nil {
		t.Fatalf("raised limit: %v", err)
	}
}
