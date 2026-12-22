package bouncer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

type badFlush struct{ *mockFirewallManager }

func (badFlush) SyncDirty(context.Context, []string) error { return errors.New("flush failed") }

func TestReviewFirstFailure(t *testing.T) {
	for _, failure := range []string{"storage", "sync"} {
		t.Run(failure, func(t *testing.T) {
			b := newTestBouncer(t, &config.Config{UnifiSites: []string{"default"}, BanTTL: time.Hour})
			if failure == "storage" {
				b.store.(*testutil.MockStore).SetError("BanPutMany", errors.New("write failed"))
			} else {
				b.fwMgr = badFlush{&mockFirewallManager{}}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			b.OnStartupSynced(func() { t.Error("startup callback fired on failure"); cancel() })
			stream := make(chan decisionBlock, 1)
			stream <- decisionBlock{banBlock(1, 1), time.Now()}
			_ = b.consumeStream(ctx, stream, make(chan error))
		})
	}
}

func TestReviewResyncDeleted(t *testing.T) {
	b := newTestBouncer(t, &config.Config{UnifiSites: []string{"default"}, BanTTL: time.Hour})
	ctx := context.Background()
	b.resyncDeleted.begin()
	defer b.resyncDeleted.end()
	d := banBlock(1, 1).New[0]
	apply := b.handler
	b.handler = func(ctx context.Context, jobs []SyncJob) []error {
		del, ok := b.decisionJob(d, "delete", "stream", time.Now())
		if !ok {
			t.Fatal("delete rejected")
		}
		if err := apply(ctx, []SyncJob{del})[0]; err != nil {
			t.Fatal(err)
		}
		return apply(ctx, jobs)
	}
	b.handleDecisionBlock(ctx, &decision.StreamResponse{New: []*decision.Decision{d}}, "resync", time.Now())
	if n, _ := b.store.BanCount(); n != 0 {
		t.Errorf("deleted decision reappeared: %d bans", n)
	}
}

func TestConsumeStreamReturnsNilWhenCanceled(t *testing.T) {
	b := newTestBouncer(t, &config.Config{UnifiSites: []string{"default"}, BanTTL: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runErr := make(chan error, 1)
	runErr <- nil
	if err := b.consumeStream(ctx, make(chan decisionBlock), runErr); err != nil {
		t.Fatalf("canceled stream returned %v", err)
	}
	closed := make(chan decisionBlock)
	close(closed)
	runErr2 := make(chan error, 1)
	runErr2 <- nil
	if err := b.consumeStream(ctx, closed, runErr2); err != nil {
		t.Fatalf("closed stream on cancellation returned %v", err)
	}
}

func TestStatusAddressBounded(t *testing.T) {
	f := newControlFixture(t)
	for _, key := range []string{"2001:db8::1", "2001:db8::/64", "2001:db8::/32", "2001:db8:1::/64"} {
		if err := f.store.BanPut(key, storage.BanEntry{IPv6: true, Claims: map[string]time.Time{"manual": {}, "https://private.invalid/secret": {}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.store.RecordEvent(storage.EventEntry{IP: "2001:db8::1", Action: "ban"}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		ip              string
		matches, events int
	}{{"2001:0db8:0:0:0:0:0:1", 3, 1}, {"2001:db8::/64", 2, 0}} {
		w := f.call(StatusPath+"?ip="+tt.ip, "", callOpts{method: http.MethodGet})
		var r StatusReport
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || len(r.Matches) != tt.matches || len(r.Events) != tt.events || strings.Contains(w.Body.String(), "secret") {
			t.Fatalf("response %d %s", w.Code, w.Body.String())
		}
		if r.Matches[0].Kind != "exact" || r.Matches[1].Kind != "covering" {
			t.Fatal(r)
		}
	}
	if f.store.Calls("BanList") != 0 || f.store.Calls("BanGet") > 194 {
		t.Fatal("unbounded address lookup")
	}
	if w := f.call(StatusPath, "", callOpts{method: http.MethodGet, token: "bad"}); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := f.call(StatusPath+"?limit=201", "", callOpts{method: http.MethodGet}); w.Code != 400 {
		t.Fatal(w.Code)
	}
}

func TestDeletionBatchKeepsOtherOwners(t *testing.T) {
	b, s, _ := newBatchBouncer(t)
	block := banBlock(1, 501)
	if !b.handleDecisionBlock(context.Background(), block, "stream", time.Now()) {
		t.Fatal("ban")
	}
	ip := *block.New[0].Value
	entry, err := s.BanGet(ip)
	if err != nil || entry == nil {
		t.Fatal(err)
	}
	entry.Claims["manual"] = time.Now().Add(time.Hour)
	if err := s.BanPut(ip, *entry); err != nil {
		t.Fatal(err)
	}
	s.ResetCalls()
	if !b.handleDecisionBlock(context.Background(), &decision.StreamResponse{Deleted: block.New}, "stream", time.Now()) {
		t.Fatal("delete")
	}
	if n, _ := s.BanCount(); n != 1 || s.Calls("BanUpdate") != 2 || s.Calls("RecordEvents") != 2 {
		t.Fatalf("%d bans, %d updates, %d event writes", n, s.Calls("BanUpdate"), s.Calls("RecordEvents"))
	}
}

func BenchmarkExpireTenThousand(b *testing.B) {
	store, err := storage.NewBboltStore(b.TempDir(), zerolog.Nop(), 10000)
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	entries := make(map[string]storage.BanEntry, 10000)
	for i := range 10000 {
		entries[fmt.Sprintf("198.51.%d.%d", i>>8, i&255)] = storage.BanEntry{Claims: map[string]time.Time{"manual": time.Unix(1, 0)}}
	}
	j := newTestJanitor(store, time.Hour)
	for b.Loop() {
		b.StopTimer()
		if err := store.BanPutMany(entries); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		j.tick(context.Background())
		if n, err := store.BanCount(); err != nil || n != 0 {
			b.Fatalf("remaining %d, %v", n, err)
		}
	}
}

func TestDisabledFamilyIgnoresNewClaimsButAcceptsDeletion(t *testing.T) {
	b, s, _ := newBatchBouncer(t)
	d := banBlock(1, 1).New[0]
	ip := "2001:db8::1"
	d.Value = &ip
	if _, ok := b.decisionJob(d, "ban", "stream", time.Now()); ok {
		t.Fatal("disabled IPv6 admitted")
	}
	if _, ok := b.decisionJob(d, "delete", "stream", time.Now()); !ok {
		t.Fatal("disabled IPv6 deletion rejected")
	}
	if n, _ := s.BanCount(); n != 0 {
		t.Fatal(n)
	}
}

func TestStatusCountsFromBbolt(t *testing.T) {
	s := newJanitorTestStore(t)
	if err := s.BanPut("198.51.100.1", storage.BanEntry{Pending: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.BanPut("198.51.100.2", storage.BanEntry{ExpiresAt: time.Unix(1, 0)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGroup("default/g", storage.GroupRecord{Site: "default", Members: []string{"198.51.100.2"}}); err != nil {
		t.Fatal(err)
	}
	r, err := ReadStatus(s, "", 50, nil)
	if err != nil || r.Summary.Active != 1 || r.Summary.Expired != 1 || r.Summary.Pending != 1 || r.Summary.Groups != 1 || r.Summary.LastGroupUpdate.IsZero() {
		t.Fatalf("%+v %v", r.Summary, err)
	}
}

type toggleFlush struct {
	*mockFirewallManager
	fail func() error
}

func (f *toggleFlush) SyncDirty(context.Context, []string) error { return f.fail() }

func TestPeriodicSyncClearsDegradedAndCompletesStartup(t *testing.T) {
	b := newTestBouncer(t, &config.Config{
		UnifiSites:   []string{"default"},
		BanTTL:       time.Hour,
		SyncInterval: 10 * time.Millisecond,
	})
	var shouldFail atomic.Bool
	shouldFail.Store(true)
	b.fwMgr = &toggleFlush{
		mockFirewallManager: &mockFirewallManager{},
		fail: func() error {
			if shouldFail.Load() {
				return errors.New("transient flush error")
			}
			return nil
		},
	}
	var degraded atomic.Bool
	b.OnDegraded = func(v bool) { degraded.Store(v) }
	synced := make(chan struct{}, 1)
	b.OnStartupSynced(func() { synced <- struct{}{} })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := make(chan decisionBlock, 1)
	stream <- decisionBlock{banBlock(1, 1), time.Now()}

	done := make(chan error, 1)
	go func() { done <- b.consumeStream(ctx, stream, make(chan error)) }()

	deadline := time.Now().Add(2 * time.Second)
	for (!b.startupDurable.Load() || !degraded.Load()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !b.startupDurable.Load() || !degraded.Load() {
		t.Fatalf("expected durable=true degraded=true, got durable=%v degraded=%v", b.startupDurable.Load(), degraded.Load())
	}
	select {
	case <-synced:
		t.Fatal("startup synced fired while flush was failing")
	default:
	}

	shouldFail.Store(false)
	syncCtx, stopSync := context.WithCancel(context.Background())
	defer stopSync()
	go b.runPeriodicSync(syncCtx)

	select {
	case <-synced:
	case <-time.After(2 * time.Second):
		t.Fatal("periodic sync did not complete startup sync after recovery")
	}
	if degraded.Load() {
		t.Fatal("periodic sync did not clear degraded readiness")
	}
	stopSync()
	cancel()
	<-done
}

type noopFailFirewall struct{ *mockFirewallManager }

func (noopFailFirewall) SyncDirty(context.Context, []string) error {
	return errors.New("unrelated shard backed off")
}
func (noopFailFirewall) Evidence(string, string, bool) string { return "absent" }

func TestManualNoopUnbanIgnoresUnrelatedDirtyShard(t *testing.T) {
	f := newControlFixture(t)
	actions := f.control.state.Load().actions
	actions.Firewall = noopFailFirewall{&mockFirewallManager{}}
	res, err := actions.Unban(context.Background(), "203.0.113.99")
	if err != nil || res.Changed || res.SyncErr != nil {
		t.Fatalf("no-op unban got res=%+v err=%v", res, err)
	}
}

func TestResyncSkipsDisabledIPv6(t *testing.T) {
	b, _, _ := newBatchBouncer(t)
	b.cfg.FirewallEnableIPv6 = false
	v6 := banBlock(1, 1).New[0]
	ip := "2001:db8::99"
	v6.Value = &ip
	passing := b.passingDecisions([]*decision.Decision{v6})
	if len(passing) != 0 {
		t.Fatalf("expected disabled IPv6 decision to be skipped by resync, got %d", len(passing))
	}
}

func TestStatusSourceCollisionAndLegacyClaim(t *testing.T) {
	s := testutil.NewMockStore()
	earlier := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	later := earlier.Add(24 * time.Hour)
	if err := s.BanPut("198.51.100.10", storage.BanEntry{
		ExpiresAt: later,
		Claims: map[string]time.Time{
			"https://private-a.invalid/key": earlier,
			"https://private-b.invalid/key": later,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.BanPut("198.51.100.11", storage.BanEntry{ExpiresAt: earlier}); err != nil {
		t.Fatal(err)
	}
	r1, err := ReadStatus(s, "198.51.100.10", 50, nil)
	if err != nil || len(r1.Matches) != 1 || !r1.Matches[0].Sources["other"].Equal(later) {
		t.Fatalf("unexpected source merge: %+v, err=%v", r1, err)
	}
	r2, err := ReadStatus(s, "198.51.100.11", 50, nil)
	if err != nil || len(r2.Matches) != 1 || !r2.Matches[0].Sources["legacy"].Equal(earlier) {
		t.Fatalf("unexpected legacy source: %+v, err=%v", r2, err)
	}
}
