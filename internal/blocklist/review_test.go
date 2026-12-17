package blocklist

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

func TestReviewFeedFailure(t *testing.T) {
	var line atomic.Value
	line.Store("198.51.100.1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, line.Load()) }))
	defer srv.Close()
	m, s, _ := newTestManager(srv.URL)
	f := Feed{URL: srv.URL, Prune: true}
	ctx := context.Background()
	if err := m.fetchFeed(ctx, f); err != nil {
		t.Fatal(err)
	}
	line.Store("198.51.100.2")
	s.SetError("BanPutMany", errors.New("write failed"))
	err := m.fetchFeed(ctx, f)
	n, _ := s.BanCount()
	if err == nil || n == 0 {
		t.Errorf("failed import returned %v; %d bans retained", err, n)
	}
}

func TestReviewRestartShortFeed(t *testing.T) {
	var size atomic.Int32
	size.Store(60)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 1; i <= int(size.Load()); i++ {
			fmt.Fprintf(w, "198.51.100.%d # US\n", i)
		}
	}))
	defer srv.Close()
	m, s, _ := newTestManager(srv.URL)
	f := Feed{URL: srv.URL, Prune: true, Include: map[string]struct{}{"US": {}}}
	ctx := context.Background()
	if err := m.fetchFeed(ctx, f); err != nil {
		t.Fatal(err)
	}
	n, _ := s.BanCount()
	if n != 60 {
		t.Fatal(n)
	}
	size.Store(1)
	m = NewFeedManager([]Feed{f}, time.Hour, 7*24*time.Hour, m.claims, nil, false, m.log)
	err := m.fetchFeed(ctx, f)
	n, _ = s.BanCount()
	if err == nil || n != 60 {
		t.Errorf("post-restart 60 to 1 returned %v; %d bans retained", err, n)
	}
}

type secondChunkFailure struct {
	storage.Store
	writes int
}

func (s *secondChunkFailure) BanPutMany(bans map[string]storage.BanEntry) error {
	s.writes++
	if s.writes == 3 {
		return errors.New("second chunk failed")
	}
	return s.Store.BanPutMany(bans)
}

func TestFeedPartialChunkAndPruneFailure(t *testing.T) {
	var body atomic.Value
	body.Store("198.51.100.7")
	srv := serveBody(t, &body)
	m, store, fw := newTestManager(srv.URL)
	feed := Feed{URL: srv.URL, Prune: true}
	ctx := context.Background()
	if err := m.fetchFeed(ctx, feed); err != nil {
		t.Fatal(err)
	}
	initial := m.lastGood[feed.sourceKey()]
	m.claims = banstate.New(&secondChunkFailure{Store: store}, fw, []string{"default"}, false)
	body.Store(untaggedBody(0, 550))
	if err := m.fetchFeed(ctx, feed); err == nil {
		t.Fatal("missing second chunk failure")
	}
	if ok, _ := store.BanExists("198.51.100.7"); !ok {
		t.Fatal("lost previous entry")
	}
	store.SetError("BanDelete", errors.New("failed delete"))
	if err := m.fetchFeed(ctx, feed); err == nil {
		t.Fatal("missing pruning failure")
	}
	if !m.lastGood[feed.sourceKey()].Equal(initial) {
		t.Fatal("advanced last good")
	}
}

func TestShrinkIgnoresDuplicateLines(t *testing.T) {
	var body atomic.Value
	body.Store(untaggedBody(0, 60))
	srv := serveBody(t, &body)
	m, _, _ := newTestManager(srv.URL)
	feed := Feed{URL: srv.URL, Prune: true}
	if err := m.fetchFeed(context.Background(), feed); err != nil {
		t.Fatal(err)
	}
	body.Store(strings.Repeat("198.51.100.7\n", 100))
	if err := m.fetchFeed(context.Background(), feed); !errors.Is(err, errPruningSkipped) {
		t.Fatal(err)
	}
}

func TestFeedOutageSurvivesRestarts(t *testing.T) {
	var body atomic.Value
	body.Store("198.51.100.1")
	server := serveBody(t, &body)
	feed := Feed{URL: server.URL, Prune: true}
	mgr, s, _ := newTestManager(server.URL)
	ctx := context.Background()
	if err := mgr.fetchFeed(ctx, feed); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := s.SaveCheckpoint(feed.sourceKey(), storage.Checkpoint{At: old, Size: 1}); err != nil {
		t.Fatal(err)
	}
	body.Store("")
	for i := 1; i <= 2; i++ {
		mgr = NewFeedManager([]Feed{feed}, time.Hour, 24*time.Hour, mgr.claims, nil, false, mgr.log)
		mgr.fetchAndApply(ctx)
		cp, err := s.Checkpoints()
		c := cp[feed.sourceKey()]
		if err != nil || !c.At.Equal(old) || !mgr.lastGood[feed.sourceKey()].Equal(old) || c.Failures != i {
			t.Fatalf("checkpoint %+v, %v", c, err)
		}
	}
}

func TestDisabledIPv6StillPrunesFilteredCountry(t *testing.T) {
	var body atomic.Value
	body.Store("198.51.100.1 # US\n2001:db8::1 # RU\n")
	srv := serveBody(t, &body)
	m, store, _ := newTestManager(srv.URL)
	m.IPv6Disabled = true
	feed := Feed{URL: srv.URL, Prune: true, Include: map[string]struct{}{"US": {}}}
	ctx := context.Background()

	// Pre-seed a previously imported RU IPv6 claim from when IPv6 was enabled.
	if err := store.BanPut("2001:db8::1", storage.BanEntry{
		IPv6:   true,
		Claims: map[string]time.Time{feed.sourceKey(): time.Now().UTC().Add(time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.fetchFeed(ctx, feed); err != nil {
		t.Fatal(err)
	}
	if exists, _ := store.BanExists("2001:db8::1"); exists {
		t.Fatal("excluded-country IPv6 claim should have been pruned even with IPv6 disabled")
	}
}

func TestFeedCanceledContextSkipsFailureCheckpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "198.51.100.1")
	}))
	defer srv.Close()
	m, store, _ := newTestManager(srv.URL)
	feed := Feed{URL: srv.URL, Prune: true}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.fetchFeed(ctx, feed); err == nil {
		t.Fatal("expected cancellation error")
	}
	cp, err := store.Checkpoints()
	if err != nil || cp[feed.sourceKey()].Failures != 0 {
		t.Fatalf("canceled fetch recorded failure checkpoint: %+v, err=%v", cp, err)
	}
}
