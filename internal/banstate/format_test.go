package banstate

import (
	"errors"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
)

func TestCheckFormat(t *testing.T) {
	expiry := time.Now().Add(time.Hour)
	claimed := func(source string) storage.BanEntry {
		return storage.BanEntry{ExpiresAt: expiry, Claims: map[string]time.Time{source: expiry}}
	}
	tests := []struct {
		name string
		seed func(storage.Store) error
		want error
	}{
		{"empty database", func(storage.Store) error { return nil }, nil},
		{"current data", func(s storage.Store) error {
			return errors.Join(
				s.BanPut("203.0.113.1", claimed("crowdsec:id:1")),
				s.BanPut("203.0.113.0/25", claimed("manual")),
				s.BanPut("203.0.113.2", claimed("blocklist:sha256:ab")),
				s.BanPut("203.0.113.3", claimed("blocklist:legacy:sha256:ab")),
				s.BanPut("203.0.113.4", claimed("legacy")),
				s.SetGroup("default\x00block-v4-0", storage.GroupRecord{Site: "default"}),
				s.SetGroup("orphan", storage.GroupRecord{}),
				s.SetPolicy("default\x00drop-v4-0", storage.PolicyRecord{Site: "default"}))
		}, nil},
		{"ban without claims", func(s storage.Store) error {
			return s.BanPut("203.0.113.1", storage.BanEntry{ExpiresAt: expiry})
		}, ErrOldFormat},
		{"host prefix", func(s storage.Store) error { return s.BanPut("203.0.113.1/32", claimed("manual")) }, ErrOldFormat},
		{"feed claim keyed by URL", func(s storage.Store) error {
			return s.BanPut("203.0.113.1", claimed("blocklist:https://feed.example/list.txt"))
		}, ErrOldFormat},
		{"group keyed by name", func(s storage.Store) error {
			return s.SetGroup("block-v4-0", storage.GroupRecord{Site: "default"})
		}, ErrOldFormat},
		{"policy keyed by name", func(s storage.Store) error {
			return s.SetPolicy("drop-v4-0", storage.PolicyRecord{Site: "default"})
		}, ErrOldFormat},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := testutil.NewMockStore()
			if err := tt.seed(store); err != nil {
				t.Fatal(err)
			}
			if err := CheckFormat(store); !errors.Is(err, tt.want) {
				t.Errorf("CheckFormat = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestCheckFormatReportsReadErrors(t *testing.T) {
	for _, method := range []string{"ListGroups", "ListPolicies"} {
		store := testutil.NewMockStore()
		failure := errors.New("unreadable")
		store.SetError(method, failure)
		if err := CheckFormat(store); !errors.Is(err, failure) {
			t.Errorf("%s failure: CheckFormat = %v", method, err)
		}
	}
}
