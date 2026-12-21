package config

import (
	"testing"
	"time"
)

func TestBlankDurationUsesDefault(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		got  func(*Config) time.Duration
		want time.Duration
	}{
		{"blank SYNC_INTERVAL", map[string]string{"SYNC_INTERVAL": ""},
			func(c *Config) time.Duration { return c.SyncInterval }, 30 * time.Second},
		{"quoted blank UNIFI_HTTP_TIMEOUT", map[string]string{"UNIFI_HTTP_TIMEOUT": `""`},
			func(c *Config) time.Duration { return c.UnifiHTTPTimeout }, 120 * time.Second},
		{"blank SYNC_INTERVAL lets FIREWALL_BATCH_WINDOW apply",
			map[string]string{"SYNC_INTERVAL": " ", "FIREWALL_BATCH_WINDOW": "45s"},
			func(c *Config) time.Duration { return c.SyncInterval }, 45 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			baseEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := tt.got(cfg); got != tt.want {
				t.Errorf("duration = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestBlankSettingUsesDefault(t *testing.T) {
	baseEnv(t)
	for _, key := range []string{
		"UNIFI_VERIFY_TLS", "UNIFI_REQUIRE_HTTPS", "CROWDSEC_LAPI_VERIFY_TLS", "FIREWALL_ENABLE_IPV6",
		"FIREWALL_RECONCILE_ON_START", "METRICS_ENABLED", "HEALTH_CHECK_LAPI",
		"METRICS_ADDR", "DATA_DIR", "DECISION_BURST_SIZE",
		"UNIFI_API_DEBUG", "UNIFI_SITES_AUTO", "UNIFI_DIAL_IPV6", "FIREWALL_LOG_DROPS",
		"CLOUDFLARE_WHITELIST_ENABLED", "CROWDSEC_LAPI_ALLOW_HTTP", "DRY_RUN",
	} {
		unsetEnv(t, key)
	}
	unset, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, blank := range []string{"", " ", `""`} {
		for key, get := range map[string]func(*Config) any{
			"UNIFI_VERIFY_TLS":             func(c *Config) any { return c.UnifiVerifyTLS },
			"UNIFI_REQUIRE_HTTPS":          func(c *Config) any { return c.UnifiRequireHTTPS },
			"CROWDSEC_LAPI_VERIFY_TLS":     func(c *Config) any { return c.CrowdSecLAPIVerifyTLS },
			"FIREWALL_ENABLE_IPV6":         func(c *Config) any { return c.FirewallEnableIPv6 },
			"FIREWALL_RECONCILE_ON_START":  func(c *Config) any { return c.FirewallReconcileOnStart },
			"METRICS_ENABLED":              func(c *Config) any { return c.MetricsEnabled },
			"HEALTH_CHECK_LAPI":            func(c *Config) any { return c.HealthCheckLAPI },
			"METRICS_ADDR":                 func(c *Config) any { return c.MetricsAddr },
			"DATA_DIR":                     func(c *Config) any { return c.DataDir },
			"DECISION_BURST_SIZE":          func(c *Config) any { return c.DecisionBurstSize },
			"UNIFI_API_DEBUG":              func(c *Config) any { return c.UnifiAPIDebug },
			"UNIFI_SITES_AUTO":             func(c *Config) any { return c.UnifiSitesAuto },
			"UNIFI_DIAL_IPV6":              func(c *Config) any { return c.UnifiDialIPv6 },
			"FIREWALL_LOG_DROPS":           func(c *Config) any { return c.FirewallLogDrops },
			"CLOUDFLARE_WHITELIST_ENABLED": func(c *Config) any { return c.CloudflareWhitelistEnabled },
			"CROWDSEC_LAPI_ALLOW_HTTP":     func(c *Config) any { return c.CrowdSecLAPIAllowHTTP },
			"DRY_RUN":                      func(c *Config) any { return c.DryRun },
		} {
			t.Run(key+"="+blank, func(t *testing.T) {
				t.Setenv(key, blank)
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if got, want := get(cfg), get(unset); got != want {
					t.Errorf("%s = %v when blank, want the default %v", key, got, want)
				}
			})
		}
	}
}

func TestBlankDefaultKeysCoverDurationsAndBooleans(t *testing.T) {
	keys := blankDefaultKeys()
	for _, want := range []string{"sync_interval", "unifi_http_timeout", "firewall_reconcile_interval", "unifi_verify_tls", "dry_run"} {
		found := false
		for _, k := range keys {
			found = found || k == want
		}
		if !found {
			t.Errorf("blankDefaultKeys() lacks %q: %v", want, keys)
		}
	}
}
