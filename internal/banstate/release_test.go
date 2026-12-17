package banstate

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/firewall"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
)

type failingSiteFirewall struct {
	firewall.Manager
	banned   map[string]bool
	failBan  map[string]error
	failDrop map[string]error
}

func newFailingSiteFirewall() *failingSiteFirewall {
	return &failingSiteFirewall{
		banned:   make(map[string]bool),
		failBan:  make(map[string]error),
		failDrop: make(map[string]error),
	}
}

func (f *failingSiteFirewall) ApplyBan(_ context.Context, _, ip string, _ bool) error {
	if err := f.failBan[ip]; err != nil {
		return err
	}
	f.banned[ip] = true
	return nil
}

func (f *failingSiteFirewall) ApplyUnban(_ context.Context, _, ip string, _ bool) error {
	if err := f.failDrop[ip]; err != nil {
		return err
	}
	delete(f.banned, ip)
	return nil
}

func TestClaimBatchDuplicateRenewalsAndPartialFailure(t *testing.T) {
	store := testutil.NewMockStore()
	fw := newFailingSiteFirewall()
	fw.failBan["198.51.100.2"] = errors.New("apply refused")
	m := New(store, fw, []string{"default"}, false)
	ctx := context.Background()

	t1 := time.Now().UTC().Add(time.Hour)
	t2 := t1.Add(2 * time.Hour)
	claims := []Claim{
		{IP: "198.51.100.1", Source: "crowdsec:id:1", Expiry: t1},
		{IP: "198.51.100.1", Source: "crowdsec:id:2", Expiry: t2}, // duplicate IP in same chunk
		{IP: "198.51.100.2", Source: "crowdsec:id:3", Expiry: t1}, // partial failure
		{IP: "198.51.100.3", Source: "crowdsec:id:4", Expiry: t1},
	}
	res, err := m.ClaimBatch(ctx, claims)
	if err != nil {
		t.Fatalf("ClaimBatch returned fatal error: %v", err)
	}
	if !res[0].Added || res[0].Err != nil {
		t.Fatalf("first claim = %+v, want Added=true Err=nil", res[0])
	}
	if res[1].Added || res[1].Err != nil {
		t.Fatalf("duplicate IP second claim = %+v, want Added=false Err=nil", res[1])
	}
	if res[2].Added || res[2].Err == nil {
		t.Fatalf("failing IP claim = %+v, want Added=false Err!=nil", res[2])
	}
	if !res[3].Added || res[3].Err != nil {
		t.Fatalf("third IP claim = %+v, want Added=true Err=nil", res[3])
	}

	e1, err := store.BanGet("198.51.100.1")
	if err != nil || e1 == nil || e1.Pending || len(e1.Claims) != 2 || !e1.ExpiresAt.Equal(t2) {
		t.Fatalf("merged entry = %+v, err=%v", e1, err)
	}
	e2, err := store.BanGet("198.51.100.2")
	if err != nil || e2 == nil || !e2.Pending {
		t.Fatalf("failed entry should remain pending: %+v, err=%v", e2, err)
	}

	// Renewal extends expiry without counting as a new ban.
	t3 := t2.Add(3 * time.Hour)
	renewRes, err := m.ClaimBatch(ctx, []Claim{{IP: "198.51.100.1", Source: "crowdsec:id:1", Expiry: t3}})
	if err != nil || renewRes[0].Added || renewRes[0].Err != nil {
		t.Fatalf("renewal = %+v, err=%v", renewRes, err)
	}
	e1, _ = store.BanGet("198.51.100.1")
	if !e1.ExpiresAt.Equal(t3) || e1.Pending {
		t.Fatalf("renewed entry = %+v", e1)
	}
}

func TestReleaseBatchRollbackAndPartialExpiry(t *testing.T) {
	ctx := context.Background()

	t.Run("rollback on BanUpdate failure restores firewall", func(t *testing.T) {
		store := testutil.NewMockStore()
		fw := newFailingSiteFirewall()
		m := New(store, fw, []string{"default"}, false)
		exp := time.Now().UTC().Add(time.Hour)
		for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
			if _, err := m.Claim(ctx, ip, false, "crowdsec:id:1", exp); err != nil {
				t.Fatal(err)
			}
		}
		store.SetError("BanUpdate", errors.New("disk full"))
		removed, err := m.ReleaseBatch(ctx, []ReleaseRequest{
			{IP: "198.51.100.1", Source: "crowdsec:id:1"},
			{IP: "198.51.100.2", Source: "crowdsec:id:1"},
		}, false)
		if err == nil {
			t.Fatal("expected BanUpdate error")
		}
		if removed[0] || removed[1] {
			t.Fatalf("reported removed despite rollback: %v", removed)
		}
		for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
			if !fw.banned[ip] {
				t.Errorf("firewall state for %s was not restored after BanUpdate failure", ip)
			}
		}
	})

	t.Run("rollback on ApplyUnban failure in non-expire mode", func(t *testing.T) {
		store := testutil.NewMockStore()
		fw := newFailingSiteFirewall()
		m := New(store, fw, []string{"default"}, false)
		exp := time.Now().UTC().Add(time.Hour)
		for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
			if _, err := m.Claim(ctx, ip, false, "crowdsec:id:1", exp); err != nil {
				t.Fatal(err)
			}
		}
		fw.failDrop["198.51.100.2"] = errors.New("unban failed")
		removed, err := m.ReleaseBatch(ctx, []ReleaseRequest{
			{IP: "198.51.100.1", Source: "crowdsec:id:1"},
			{IP: "198.51.100.2", Source: "crowdsec:id:1"},
		}, false)
		if err == nil || removed[0] || removed[1] {
			t.Fatalf("got removed=%v err=%v", removed, err)
		}
		if !fw.banned["198.51.100.1"] || !fw.banned["198.51.100.2"] {
			t.Fatalf("expected both bans restored in firewall: %+v", fw.banned)
		}
		if n, _ := store.BanCount(); n != 2 {
			t.Fatalf("expected both bans kept in store, got %d", n)
		}
	})

	t.Run("partial failure in expire mode keeps failed IP and deletes others", func(t *testing.T) {
		store := testutil.NewMockStore()
		fw := newFailingSiteFirewall()
		m := New(store, fw, []string{"default"}, false)
		past := time.Now().UTC().Add(-time.Minute)
		future := time.Now().UTC().Add(time.Hour)
		for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
			if err := store.BanPut(ip, storage.BanEntry{
				ExpiresAt: past,
				Claims:    map[string]time.Time{"manual": past},
			}); err != nil {
				t.Fatal(err)
			}
			fw.banned[ip] = true
		}
		// Renewed address must survive the expiry batch.
		if err := store.BanPut("198.51.100.3", storage.BanEntry{
			ExpiresAt: future,
			Claims:    map[string]time.Time{"manual": future},
		}); err != nil {
			t.Fatal(err)
		}
		fw.banned["198.51.100.3"] = true

		fw.failDrop["198.51.100.1"] = errors.New("controller error")
		removed, err := m.ReleaseBatch(ctx, []ReleaseRequest{
			{IP: "198.51.100.1"},
			{IP: "198.51.100.2"},
			{IP: "198.51.100.2"}, // duplicate in same chunk
			{IP: "198.51.100.3"}, // renewed since scan
		}, true)
		if err == nil {
			t.Fatal("expected partial error")
		}
		if removed[0] || !removed[1] || removed[2] || removed[3] {
			t.Fatalf("unexpected removed flags: %v", removed)
		}
		if !fw.banned["198.51.100.1"] || fw.banned["198.51.100.2"] || !fw.banned["198.51.100.3"] {
			t.Fatalf("unexpected firewall state: %+v", fw.banned)
		}
		ok1, _ := store.BanExists("198.51.100.1")
		ok2, _ := store.BanExists("198.51.100.2")
		ok3, _ := store.BanExists("198.51.100.3")
		if !ok1 || ok2 || !ok3 {
			t.Fatalf("unexpected store presence: ip1=%v ip2=%v ip3=%v", ok1, ok2, ok3)
		}
	})
}
