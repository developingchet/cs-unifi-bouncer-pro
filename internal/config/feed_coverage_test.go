package config

import (
	"strings"
	"testing"
)

func TestBlocklistMaxCoverage(t *testing.T) {
	tests := []struct {
		name, value string
		want        int
		wantErr     bool
	}{
		{name: "default", want: 25},
		{name: "raised", value: "60", want: 60},
		{name: "zero", value: "0", wantErr: true},
		{name: "over 100", value: "101", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, "UNIFI_URL", "https://192.168.1.1")
			setEnv(t, "UNIFI_API_KEY", "key")
			setEnv(t, "CROWDSEC_LAPI_KEY", "lapi-key")
			if tt.value != "" {
				setEnv(t, "BLOCKLIST_MAX_COVERAGE", tt.value)
			}
			cfg, err := Load()
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "BLOCKLIST_MAX_COVERAGE") {
					t.Fatalf("err = %v, want BLOCKLIST_MAX_COVERAGE error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.BlocklistMaxCoverage != tt.want {
				t.Fatalf("BlocklistMaxCoverage = %d, want %d", cfg.BlocklistMaxCoverage, tt.want)
			}
		})
	}
}

func TestInsecureFeedWarnings(t *testing.T) {
	cfg := &Config{
		BlocklistURLs: []string{
			"https://feeds.example.com/a.txt",
			"http://feeds.example.com/b.txt?token=hidden",
			"http://127.0.0.1:8000/c.txt",
		},
		AbuseIPDBList:        "7d",
		AbuseIPDBURLOverride: "http://mirror.example.com/7d",
	}
	got := cfg.InsecureFeedWarnings()
	if len(got) != 2 || !strings.HasPrefix(got[0], "BLOCKLIST_URLS entry 2 ") || !strings.HasPrefix(got[1], "ABUSEIPDB_URL ") {
		t.Fatalf("warnings = %q, want entry 2 and ABUSEIPDB_URL", got)
	}
	if strings.Contains(strings.Join(got, ""), "hidden") {
		t.Errorf("warnings repeat the URL: %q", got)
	}
	if got := (&Config{}).InsecureFeedWarnings(); len(got) != 0 {
		t.Errorf("warnings without feeds = %q", got)
	}
}
