package whitelist

import (
	"context"
	"errors"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

func TestReviewStaleAllow(t *testing.T) {
	c := testutil.NewMockController()
	m := NewManager(c, []string{"default"}, cloudflareTestProvider(t), zerolog.Nop())
	m.SetIPv6(false)
	p := []ZonePairConfig{{SrcName: "External", DstName: "Dmz"}, {SrcName: "External", DstName: "Lan"}}
	ctx := context.Background()
	if err := m.Sync(ctx, p); err != nil {
		t.Fatal(err)
	}
	c.SetError("DeleteZonePolicy", errors.New("delete failed"))
	err := m.Sync(ctx, p[:1])
	names := whitelistPolicyNames(t, c, "default")
	if err == nil {
		t.Errorf("sync err=%v, policies remaining=%v", err, names)
	}

	if err := m.Sync(ctx, p[:1]); err != nil {
		t.Fatal(err)
	}
	if got := whitelistPolicyNames(t, c, "default"); len(got) != 1 {
		t.Fatalf("stale policy after retry: %v", got)
	}
}
