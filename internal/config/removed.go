package config

import (
	"fmt"
	"os"
	"strings"
)

// renamedSettings are settings that no longer work under their old name.
// Ignoring one would change what the bouncer does without a word, so it stops
// startup.
var renamedSettings = []struct{ old, current string }{
	{"FIREWALL_GROUP_CAPACITY", "SHARD_LIMIT"},
	{"FIREWALL_GROUP_CAPACITY_V4", "SHARD_LIMIT_V4"},
	{"FIREWALL_GROUP_CAPACITY_V6", "SHARD_LIMIT_V6"},
	{"ENABLE_IPV6", "UNIFI_DIAL_IPV6"},
	{"FIREWALL_BATCH_WINDOW", "SYNC_INTERVAL"},
	{"CLOUDFLARE_ZWHITELIST_ENABLED", "CLOUDFLARE_WHITELIST_ENABLED"},
}

// ignoredSettings are removed settings that need no replacement.
var ignoredSettings = []string{
	"FIREWALL_FLUSH_CONCURRENCY", "BLOCKLIST_NAME_PREFIX", "DECISION_RATE_LIMIT", "DECISION_BURST_SIZE",
}

// checkRemovedSettings returns an error for a setting that has to be renamed
// and a warning for each one that can be deleted.
func checkRemovedSettings() (warnings []string, err error) {
	set := func(name string) bool { return strings.TrimSpace(os.Getenv(name)) != "" }
	for _, s := range renamedSettings {
		if set(s.old) {
			return nil, fmt.Errorf("%s is no longer supported; use %s", s.old, s.current)
		}
	}
	for _, name := range ignoredSettings {
		if set(name) {
			warnings = append(warnings, name+" has no effect; remove it")
		}
	}
	return warnings, nil
}
