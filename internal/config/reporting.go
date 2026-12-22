package config

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
)

// defaultReportDailyLimit is the number of reports a free AbuseIPDB account may
// send per day.
const defaultReportDailyLimit = 1000

// ReportDailyLimitFromEnv returns ABUSEIPDB_REPORT_DAILY_LIMIT without loading
// the rest of the configuration, for the status commands.
func ReportDailyLimitFromEnv() int {
	limit, err := strconv.Atoi(stripEnvQuotes(strings.TrimSpace(os.Getenv("ABUSEIPDB_REPORT_DAILY_LIMIT"))))
	if err != nil || limit < 1 {
		return defaultReportDailyLimit
	}
	return limit
}

// ReportWhitelist returns the addresses that are never reported to AbuseIPDB:
// those of ABUSEIPDB_REPORT_WHITELIST and of BLOCK_WHITELIST.
func (c *Config) ReportWhitelist() ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, setting := range []struct {
		name    string
		entries []string
	}{
		{"ABUSEIPDB_REPORT_WHITELIST", c.AbuseIPDBReportWhitelist},
		{"BLOCK_WHITELIST", c.BlockWhitelist},
	} {
		networks, err := decision.ParseWhitelist(setting.entries)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", setting.name, err)
		}
		for _, network := range networks {
			addr, ok := netip.AddrFromSlice(network.IP)
			bits, _ := network.Mask.Size()
			prefix := netip.PrefixFrom(addr, bits)
			if !ok || !prefix.IsValid() {
				return nil, fmt.Errorf("%s: invalid network %s", setting.name, network)
			}
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes, nil
}

// ReportScenarioExclude returns the scenarios that are never reported to
// AbuseIPDB: those of ABUSEIPDB_REPORT_SCENARIO_EXCLUDE and the ones that are
// not blocked either.
func (c *Config) ReportScenarioExclude() []string {
	return slices.Concat(c.AbuseIPDBReportScenarioExclude, c.BlockScenarioExclude)
}

// validateReporting checks the AbuseIPDB reporting settings. A dry run sends
// nothing, so it needs no API key.
func (c *Config) validateReporting() error {
	if !c.AbuseIPDBReportEnabled {
		if c.AbuseIPDBAPIKey != "" {
			c.DeprecationWarnings = append(c.DeprecationWarnings,
				"ABUSEIPDB_API_KEY is set but nothing is reported to AbuseIPDB; set ABUSEIPDB_REPORT_ENABLED=true to report")
		}
		return nil
	}
	if c.AbuseIPDBAPIKey == "" && !c.DryRun {
		return fmt.Errorf("ABUSEIPDB_API_KEY is required when ABUSEIPDB_REPORT_ENABLED=true")
	}
	if strings.ContainsFunc(c.AbuseIPDBAPIKey, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fmt.Errorf("ABUSEIPDB_API_KEY contains a space, line break or other character an API key cannot have")
	}
	if c.AbuseIPDBReportDailyLimit < 1 {
		return fmt.Errorf("ABUSEIPDB_REPORT_DAILY_LIMIT must be at least 1; got %d", c.AbuseIPDBReportDailyLimit)
	}
	if c.AbuseIPDBReportMinDuration < 0 {
		return fmt.Errorf("ABUSEIPDB_REPORT_MIN_DURATION must not be negative; got %s", c.AbuseIPDBReportMinDuration)
	}
	_, err := c.ReportWhitelist()
	return err
}
