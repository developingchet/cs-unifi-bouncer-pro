package storage

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	bolt "go.etcd.io/bbolt"
)

func TestReadBans(t *testing.T) {
	dir := t.TempDir()
	store, err := NewBboltStore(dir, zerolog.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	exp1 := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	exp2 := time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := store.BanPut("198.51.100.1", BanEntry{
		ExpiresAt: exp1,
		Claims:    map[string]time.Time{"manual": exp1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.BanPut("2001:db8::1", BanEntry{
		IPv6:      true,
		ExpiresAt: exp2,
		Claims:    map[string]time.Time{"crowdsec:id:1": exp2},
	}); err != nil {
		t.Fatal(err)
	}

	bboltDB := store.(*bboltStore).db
	beforeTx := bboltDB.Stats().TxN

	// Missing keys are omitted, duplicates are returned once, and the whole
	// batch runs in a single bbolt read transaction.
	got, err := ReadBans(store, []string{"198.51.100.1", "198.51.100.99", "198.51.100.1", "2001:db8::1", "203.0.113.5"})
	if err != nil {
		t.Fatalf("ReadBans: %v", err)
	}
	if afterTx := bboltDB.Stats().TxN; afterTx-beforeTx != 1 {
		t.Errorf("ReadBans opened %d read transactions, want 1", afterTx-beforeTx)
	}
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(got), got)
	}
	if !got["198.51.100.1"].ExpiresAt.Equal(exp1) || !got["2001:db8::1"].IPv6 {
		t.Fatalf("unexpected decoded entries: %+v", got)
	}

	// Mutating the returned map and its claims does not affect subsequent reads.
	got["198.51.100.1"].Claims["mutated"] = time.Now()
	got["198.51.100.200"] = BanEntry{ExpiresAt: exp2}
	again, err := ReadBans(store, []string{"198.51.100.1", "198.51.100.200"})
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 1 || len(again["198.51.100.1"].Claims) != 1 {
		t.Fatalf("returned map leaked mutation into store: %+v", again)
	}

	// A corrupt value surfaces a decode error instead of silently skipping.
	if err := bboltDB.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketBans)).Put([]byte("198.51.100.50"), []byte{0xff, 0x00, 0xc1})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBans(store, []string{"198.51.100.1", "198.51.100.50"}); err == nil {
		t.Fatal("expected decode error for corrupt entry")
	}
}

func TestReadOnlyMissingBucketsDoNotPanic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bouncer.db")
	raw, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenBboltFileReadOnlyTimeout(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if entries, err := ReadBans(store, []string{"198.51.100.1"}); err != nil || len(entries) != 0 {
		t.Fatalf("ReadBans on empty DB: %v, %v", entries, err)
	}
	visited := 0
	if err := WalkBans(store, func(string, BanEntry) { visited++ }); err != nil || visited != 0 {
		t.Fatalf("WalkBans on empty DB: visited=%d err=%v", visited, err)
	}
	counts, err := store.(*bboltStore).StatusCounts(time.Now())
	if err != nil || counts.Active != 0 || counts.Expired != 0 || counts.Groups != 0 || counts.Policies != 0 {
		t.Fatalf("StatusCounts on empty DB: %+v err=%v", counts, err)
	}
}

func TestReadOnlyLockTimeoutBoundsWait(t *testing.T) {
	dir := t.TempDir()
	writer, err := NewBboltStore(dir, zerolog.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	start := time.Now()
	_, err = NewBboltStoreReadOnlyTimeout(dir, 100*time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrDatabaseLocked) {
		t.Fatalf("expected ErrDatabaseLocked, got %v", err)
	}
	if elapsed > time.Second {
		t.Errorf("read-only probe took %s, expected under 1s", elapsed)
	}
}
