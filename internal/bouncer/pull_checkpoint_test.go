package bouncer

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

func TestPullCheckpointIsSavedSparingly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := testutil.NewMockStore()
		pull := pullCheckpoint{store: store, log: zerolog.Nop()}
		saves := func() int { return store.Calls("SaveCheckpoint") }

		pull.save()
		if saves() != 0 {
			t.Fatal("saved before the first response")
		}
		pull.done(false)
		if saves() != 1 {
			t.Fatalf("saves after the first response = %d, want 1", saves())
		}
		for range 19 {
			time.Sleep(30 * time.Second)
			pull.done(false)
		}
		if saves() != 1 {
			t.Errorf("saves after 9m30s without decisions = %d, want 1", saves())
		}
		time.Sleep(30 * time.Second)
		pull.done(false)
		if saves() != 2 {
			t.Errorf("saves after 10m without decisions = %d, want 2", saves())
		}
		time.Sleep(30 * time.Second)
		pull.done(true)
		if saves() != 3 {
			t.Errorf("saves after a response with decisions = %d, want 3", saves())
		}
		time.Sleep(30 * time.Second)
		pull.done(false)
		want := time.Now()
		pull.save()
		pull.save()
		if saves() != 4 {
			t.Errorf("saves after shutdown = %d, want 4", saves())
		}
		checkpoints, err := store.Checkpoints()
		if err != nil || !checkpoints[streamCheckpoint].At.Equal(want) {
			t.Errorf("stored time = %v (err %v), want %v", checkpoints[streamCheckpoint].At, err, want)
		}
	})
}

func TestLiveCheckpointsReportTheLastPull(t *testing.T) {
	metrics.StreamPull.Set(2_000_000_000)
	t.Cleanup(func() { metrics.StreamPull.Set(0) })
	store := testutil.NewMockStore()
	if err := store.SaveCheckpoint(streamCheckpoint, storage.Checkpoint{At: time.Unix(1_999_999_000, 0)}); err != nil {
		t.Fatal(err)
	}
	got, err := liveCheckpoints(store)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Unix(2_000_000_000, 0); !got[streamCheckpoint].At.Equal(want) {
		t.Errorf("last pull = %v, want %v", got[streamCheckpoint].At, want)
	}
}

func TestStreamSavesLastPullAtShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newSynctestSession(t, config.Config{})
		begin := time.Now()
		t.Cleanup(func() { metrics.StreamPull.Set(0) })
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- s.processStream(ctx) }()
		time.Sleep(5*time.Minute + time.Second)
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("processStream = %v, want nil on shutdown", err)
		}
		checkpoints, err := s.store.Checkpoints()
		if err != nil {
			t.Fatal(err)
		}
		if got := checkpoints[streamCheckpoint].At.Sub(begin); got != 5*time.Minute {
			t.Errorf("stored last pull = %s after the start, want 5m", got)
		}
	})
}
