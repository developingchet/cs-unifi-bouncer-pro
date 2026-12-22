package banstate

import (
	"errors"
	"fmt"
	"strings"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

// ErrOldFormat is returned for a database that 2.x has not converted yet.
var ErrOldFormat = errors.New("the database holds data written by 1.x; start the latest 2.x release once to convert it")

// CheckFormat returns ErrOldFormat when store holds data as 1.x wrote it: a
// ban without claims, one keyed as a /32 or /128 prefix, a blocklist claim
// keyed by URL, or a group or policy record that is not keyed by site. Read
// as they are, such bans would never expire and such records would be created
// a second time on the controller.
func CheckFormat(store storage.Store) error {
	old := false
	err := storage.WalkBans(store, func(ip string, entry storage.BanEntry) {
		if _, hostPrefix := decision.HostPrefixAddress(ip); hostPrefix || len(entry.Claims) == 0 {
			old = true
		}
		for source := range entry.Claims {
			if feed, ok := strings.CutPrefix(source, "blocklist:"); ok &&
				!strings.HasPrefix(feed, "sha256:") && !strings.HasPrefix(feed, "legacy:sha256:") {
				old = true
			}
		}
	})
	if err != nil {
		return fmt.Errorf("read bans: %w", err)
	}
	groups, err := store.ListGroups()
	if err != nil {
		return fmt.Errorf("list groups: %w", err)
	}
	for key, rec := range groups {
		old = old || bareKey(key, rec.Site)
	}
	policies, err := store.ListPolicies()
	if err != nil {
		return fmt.Errorf("list policies: %w", err)
	}
	for key, rec := range policies {
		old = old || bareKey(key, rec.Site)
	}
	if old {
		return ErrOldFormat
	}
	return nil
}

// bareKey reports whether key lacks the site prefix. Records without a site
// were never matched to one and are left alone.
func bareKey(key, site string) bool {
	return site != "" && !strings.Contains(key, "\x00")
}
