package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func setReportingEnv(t *testing.T, env map[string]string) {
	t.Helper()
	setEnv(t, "UNIFI_URL", "https://192.168.1.1")
	setEnv(t, "UNIFI_API_KEY", "key")
	setEnv(t, "CROWDSEC_LAPI_KEY", "lapi-key")
	for name, value := range env {
		setEnv(t, name, value)
	}
}

func TestReportingSettings(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("file-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setReportingEnv(t, map[string]string{
		"ABUSEIPDB_REPORT_ENABLED":          "true",
		"ABUSEIPDB_API_KEY_FILE":            keyFile,
		"ABUSEIPDB_REPORT_DAILY_LIMIT":      "",
		"ABUSEIPDB_REPORT_MIN_DURATION":     "4h",
		"ABUSEIPDB_REPORT_WHITELIST":        `"198.51.100.7, 2001:db8::/48"`,
		"ABUSEIPDB_REPORT_SCENARIO_EXCLUDE": "'http-probing','http-crawl'",
		"BLOCK_WHITELIST":                   "203.0.113.0/24",
		"BLOCK_SCENARIO_EXCLUDE":            "ssh-slow-bf",
	})
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AbuseIPDBReportEnabled || cfg.AbuseIPDBAPIKey != "file-key" || cfg.AbuseIPDBReportDailyLimit != 1000 ||
		cfg.AbuseIPDBReportMinDuration != 4*time.Hour || cfg.AbuseIPDBReportManual {
		t.Errorf("settings = %v %d %s %v", cfg.AbuseIPDBReportEnabled, cfg.AbuseIPDBReportDailyLimit,
			cfg.AbuseIPDBReportMinDuration, cfg.AbuseIPDBReportManual)
	}
	whitelist, err := cfg.ReportWhitelist()
	if err != nil {
		t.Fatal(err)
	}
	var prefixes []string
	for _, prefix := range whitelist {
		prefixes = append(prefixes, prefix.String())
	}
	if want := []string{"198.51.100.7/32", "2001:db8::/48", "203.0.113.0/24"}; !slices.Equal(prefixes, want) {
		t.Errorf("whitelist = %v, want %v", prefixes, want)
	}
	if got, want := cfg.ReportScenarioExclude(), []string{"http-probing", "http-crawl", "ssh-slow-bf"}; !slices.Equal(got, want) {
		t.Errorf("excluded scenarios = %v, want %v", got, want)
	}
}

func TestReportingIsOffByDefault(t *testing.T) {
	setReportingEnv(t, nil)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AbuseIPDBReportEnabled {
		t.Error("reporting is on by default")
	}
}

func TestReportingKeyWithoutReportingWarns(t *testing.T) {
	setReportingEnv(t, map[string]string{"ABUSEIPDB_API_KEY": "secret-value"})
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	warnings := strings.Join(cfg.DeprecationWarnings, "\n")
	if !strings.Contains(warnings, "ABUSEIPDB_REPORT_ENABLED=true") || strings.Contains(warnings, "secret-value") {
		t.Errorf("warnings = %q", warnings)
	}
}

func TestReportingValidation(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{"complete", nil, ""},
		{"no key", map[string]string{"ABUSEIPDB_API_KEY": ""}, "ABUSEIPDB_API_KEY is required"},
		{"dry run without a key", map[string]string{"ABUSEIPDB_API_KEY": "", "DRY_RUN": "true"}, ""},
		{"line break in the key", map[string]string{"ABUSEIPDB_API_KEY": "secret\nvalue"}, "ABUSEIPDB_API_KEY contains"},
		{"no reports", map[string]string{"ABUSEIPDB_REPORT_DAILY_LIMIT": "0"}, "ABUSEIPDB_REPORT_DAILY_LIMIT"},
		{"negative duration", map[string]string{"ABUSEIPDB_REPORT_MIN_DURATION": "-1h"}, "ABUSEIPDB_REPORT_MIN_DURATION"},
		{"bad whitelist", map[string]string{"ABUSEIPDB_REPORT_WHITELIST": "203.0.113.300"}, "ABUSEIPDB_REPORT_WHITELIST"},
		{"off with bad values", map[string]string{"ABUSEIPDB_REPORT_ENABLED": "false", "ABUSEIPDB_REPORT_DAILY_LIMIT": "0"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setReportingEnv(t, map[string]string{"ABUSEIPDB_REPORT_ENABLED": "true", "ABUSEIPDB_API_KEY": "secret-value"})
			for name, value := range tt.env {
				setEnv(t, name, value)
			}
			_, err := Load()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatal(err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			case err != nil && strings.Contains(err.Error(), "secret"):
				t.Fatalf("the error shows the key: %v", err)
			}
		})
	}
}

func TestReportDailyLimitFromEnv(t *testing.T) {
	for value, want := range map[string]int{"": 1000, "3000": 3000, `"50"`: 50, "0": 1000, "many": 1000} {
		setEnv(t, "ABUSEIPDB_REPORT_DAILY_LIMIT", value)
		if got := ReportDailyLimitFromEnv(); got != want {
			t.Errorf("limit for %q = %d, want %d", value, got, want)
		}
	}
}
