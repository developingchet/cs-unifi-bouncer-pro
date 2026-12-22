package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/rs/zerolog"
)

// A refused database is left as it was, so 2.x can still convert it.
func TestOpenStoreRefusesUnconvertedDatabase(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.NewBboltStore(dir, zerolog.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BanPut("203.0.113.7", storage.BanEntry{ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bouncer.db")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, dryRun := range []bool{true, false} {
		if _, err := openStore(&config.Config{DataDir: dir, DryRun: dryRun}, zerolog.Nop()); !errors.Is(err, banstate.ErrOldFormat) {
			t.Fatalf("dry run %v: openStore = %v, want %v", dryRun, err, banstate.ErrOldFormat)
		}
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the refused database file changed (read error %v)", err)
	}
	store, err = storage.NewBboltStore(dir, zerolog.Nop(), 0)
	if err != nil {
		t.Fatalf("the refused database is still locked: %v", err)
	}
	defer store.Close()
	if entry, err := store.BanGet("203.0.113.7"); err != nil || entry == nil || entry.Claims != nil {
		t.Errorf("ban after the refusal = %+v, %v; want it unchanged", entry, err)
	}
}
