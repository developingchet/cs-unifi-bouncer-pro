package abuseipdb

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/rs/zerolog"
)

func testStore(t *testing.T) *store {
	t.Helper()
	s, err := openStore(filepath.Join(t.TempDir(), "abuseipdb.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.close() })
	return s
}

func testCandidate(i int, endsAt time.Time) candidate {
	addr := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
	return candidate{key: fmt.Sprintf("uuid:%d", i), addr: addr, scenario: "ssh-bf", endsAt: endsAt}
}

func keyCount(t *testing.T, s *store, bucket []byte) int {
	t.Helper()
	n := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucket).ForEach(func(_, _ []byte) error { n++; return nil })
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReadStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "abuseipdb.db")
	if _, err := ReadStatus(path, 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadStatus() without a database = %v, want fs.ErrNotExist", err)
	}
	cfg := Config{Path: path, APIKey: testKey, DailyLimit: 10}
	r, err := Open(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStatus(path, 10); !errors.Is(err, ErrLocked) {
		t.Errorf("ReadStatus() of an open database = %v, want ErrLocked", err)
	}
	if _, err := Open(cfg, zerolog.Nop()); !errors.Is(err, ErrLocked) {
		t.Errorf("a second Open() = %v, want ErrLocked", err)
	}
	r.Submit([]Decision{detection(addrA)}, time.Now(), false)
	r.record(t.Context(), <-r.blocks)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := ReadStatus(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	wantEqual(t, "status", s, Status{QuotaLimit: 10, Queued: 1})

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		wantEqual(t, "file mode", info.Mode().Perm(), fs.FileMode(0o600))
	}
}

func TestPrune(t *testing.T) {
	s := testStore(t)
	short, long := testCandidate(1, testStart.Add(time.Hour)), testCandidate(2, testStart.Add(72*time.Hour))
	if _, err := s.enqueue([]candidate{short, long}, testStart, testStart); err != nil {
		t.Fatal(err)
	}
	if err := s.settle(settlement{addr: short.addr, at: testStart, remove: true, cooldown: true}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		after                              time.Duration
		dropped, handled, cooldown, queued int
	}{
		{minHandledTime - time.Second, 0, 2, 1, 1},
		{minHandledTime + time.Second, 1, 2, 0, 0},
		{minHandledTime + handledMargin, 0, 1, 0, 0},
		{72 * time.Hour, 0, 1, 0, 0},
		{72*time.Hour + handledMargin, 0, 0, 0, 0},
	} {
		dropped, err := s.prune(testStart.Add(step.after))
		if err != nil {
			t.Fatal(err)
		}
		wantEqual(t, "dropped reports", dropped, step.dropped)
		wantEqual(t, "handled decisions", keyCount(t, s, bucketHandled), step.handled)
		wantEqual(t, "cooldowns", keyCount(t, s, bucketCooldown), step.cooldown)
		wantEqual(t, "queued reports", keyCount(t, s, bucketQueue), step.queued)
	}
}

func TestPrune_BoundsHandledDecisions(t *testing.T) {
	s := testStore(t)
	candidates := make([]candidate, maxHandled+2)
	for i := range candidates {
		candidates[i] = candidate{key: fmt.Sprintf("uuid:%d", i), endsAt: testStart.Add(48 * time.Hour)}
	}
	candidates[7].endsAt = testStart.Add(30 * time.Hour)
	candidates[9].endsAt = testStart.Add(31 * time.Hour)
	if err := s.markHandled(candidates, testStart, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.prune(testStart); err != nil {
		t.Fatal(err)
	}
	wantEqual(t, "handled decisions", keyCount(t, s, bucketHandled), maxHandled)
	err := s.db.View(func(tx *bolt.Tx) error {
		for _, i := range []int{7, 9} {
			if tx.Bucket(bucketHandled).Get([]byte(candidates[i].key)) != nil {
				t.Errorf("decision %d ends first and is still remembered", i)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestWrongClock checks that times stored while the clock ran far ahead do not
// hold reports back once it is right.
func TestWrongClock(t *testing.T) {
	s := testStore(t)
	future := testStart.AddDate(10, 0, 0)
	accept := func(netip.Addr, queueEntry) string { return "" }
	a, b := testCandidate(1, testStart), testCandidate(2, testStart)
	if _, err := s.enqueue([]candidate{a, b}, testStart, testStart); err != nil {
		t.Fatal(err)
	}
	err := s.settle(settlement{
		addr: a.addr, at: future, remove: true, cooldown: true, accepted: true,
		pause: pause{Reason: PauseRateLimited, Until: future.Add(time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		return putJSON(tx.Bucket(bucketQueue), []byte(b.addr.String()), queueEntry{ReceivedAt: testStart, NotBefore: future})
	})
	if err != nil {
		t.Fatal(err)
	}

	status, err := s.status(testStart, 10)
	if err != nil {
		t.Fatal(err)
	}
	wantEqual(t, "pause reason", status.PauseReason, "")
	res, err := s.reserve(testStart, 10, accept)
	if err != nil {
		t.Fatal(err)
	}
	wantEqual(t, "reserved", res.addr, b.addr)
	a.key = "uuid:new"
	if _, err := s.enqueue([]candidate{a}, testStart, testStart); err != nil {
		t.Fatal(err)
	}
	queued, err := s.queued(a.addr)
	if err != nil {
		t.Fatal(err)
	}
	wantEqual(t, "queued despite the cooldown", queued, true)
}

func TestReserve_RemovesCorruptEntries(t *testing.T) {
	s := testStore(t)
	err := s.db.Update(func(tx *bolt.Tx) error {
		queue := tx.Bucket(bucketQueue)
		return errors.Join(queue.Put([]byte("nonsense"), []byte("{}")), queue.Put([]byte(addrA), []byte("{")))
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.reserve(testStart, 10, func(netip.Addr, queueEntry) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	wantEqual(t, "skipped", res.skipped, map[string]int{skipCorrupt: 2})
	wantEqual(t, "a report was picked", res.addr.IsValid(), false)
	wantEqual(t, "queued", keyCount(t, s, bucketQueue), 0)
}
