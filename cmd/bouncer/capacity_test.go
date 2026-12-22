package main

import (
	"os"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
)

// capacitySettings are the environment variables that size a shard.
var capacitySettings = []string{
	"SHARD_LIMIT",
	"SHARD_LIMIT_V4",
	"SHARD_LIMIT_V6",
}

// loadWithCapacity loads the configuration with only the given capacity
// settings present in the environment.
func loadWithCapacity(t *testing.T, env map[string]string) *config.Config {
	t.Helper()
	t.Setenv("UNIFI_URL", "https://192.0.2.1")
	t.Setenv("UNIFI_API_KEY", "key")
	t.Setenv("CROWDSEC_LAPI_KEY", "key")
	for _, key := range capacitySettings {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	for key, value := range env {
		t.Setenv(key, value)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	return cfg
}

func TestShardLimit(t *testing.T) {
	tests := []struct {
		name           string
		env            map[string]string
		wantV4, wantV6 int
	}{
		{"nothing set", nil, 10000, 10000},
		{"SHARD_LIMIT", map[string]string{"SHARD_LIMIT": "5000"}, 5000, 5000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v4, v6 := resolveCapacities(loadWithCapacity(t, tt.env))
			if v4 != tt.wantV4 || v6 != tt.wantV6 {
				t.Fatalf("capacities = %d/%d, want %d/%d", v4, v6, tt.wantV4, tt.wantV6)
			}
		})
	}
}

func TestShardLimitPerFamily(t *testing.T) {
	tests := []struct {
		name           string
		env            map[string]string
		wantV4, wantV6 int
	}{
		{"IPv4 limit", map[string]string{"SHARD_LIMIT_V4": "2000"}, 2000, 10000},
		{"IPv6 limit", map[string]string{"SHARD_LIMIT_V6": "1000"}, 10000, 1000},
		{"capped at SHARD_LIMIT", map[string]string{"SHARD_LIMIT_V4": "9000", "SHARD_LIMIT": "5000"}, 5000, 5000},
		{"zero uses SHARD_LIMIT", map[string]string{"SHARD_LIMIT_V4": "0", "SHARD_LIMIT": "5000"}, 5000, 5000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v4, v6 := resolveCapacities(loadWithCapacity(t, tt.env))
			if v4 != tt.wantV4 || v6 != tt.wantV6 {
				t.Fatalf("capacities = %d/%d, want %d/%d", v4, v6, tt.wantV4, tt.wantV6)
			}
		})
	}
}
