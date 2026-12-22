package abuseipdb

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPublicScenario(t *testing.T) {
	tests := []struct {
		name     string
		origin   string
		scenario string
		want     string
	}{
		{"default ban from localhost", "cscli", "manual 'ban' from 'localhost'", manualReason},
		{"default ban from host name", "cscli", "manual 'ban' from 'web-01'", manualReason},
		{"default captcha", "cscli", "manual 'captcha' from 'web-01'", manualReason},
		{"default with generated login", "cscli", "manual 'ban' from '0f3c2a9b8d7e4f6a1b2c3d4e5f6a7b8cXk9mQ2pR7sT4vW1y'", manualReason},
		{"default with empty login", "cscli", "manual 'ban' from ''", manualReason},
		{"default with quote in login", "cscli", "manual 'ban' from 'o'brien'", manualReason},
		{"default with line break in login", "cscli", "manual 'ban' from 'web\n01'", manualReason},
		{"operator reason", "cscli", "manual ban", "manual ban"},
		{"operator reason naming a host", "cscli", "brute force seen on web-01", "brute force seen on web-01"},
		{"text after the login", "cscli", "manual 'ban' from 'web-01' by ops", "manual 'ban' from 'web-01' by ops"},
		{"text before the default", "cscli", "note: manual 'ban' from 'web-01'", "note: manual 'ban' from 'web-01'"},
		{"empty reason", "cscli", "", ""},
		{"detection", "crowdsec", "crowdsecurity/ssh-bf", "crowdsecurity/ssh-bf"},
		{"detection with default-shaped text", "crowdsec", "manual 'ban' from 'web-01'", "manual 'ban' from 'web-01'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantEqual(t, "scenario", publicScenario(tt.origin, tt.scenario), tt.want)
		})
	}
}

func TestReportComment(t *testing.T) {
	const prefix = "CrowdSec detection | scenario: "
	tests := []struct {
		name     string
		scenario string
		want     string
	}{
		{"author", "crowdsecurity/ssh-bf", prefix + "ssh-bf"},
		{"no author", "ssh-bf", prefix + "ssh-bf"},
		{"control characters", "ssh\x00-\r\nbf\u0085", prefix + "ssh-bf"},
		{"invalid UTF-8", "ssh\xff-bf", prefix + "ssh-bf"},
		{"other scripts", "myorg/überfall", prefix + "überfall"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantEqual(t, "comment", reportComment(tt.scenario), tt.want)
		})
	}

	long := reportComment(strings.Repeat("ü", 2*maxCommentLength))
	wantEqual(t, "length in characters", utf8.RuneCountInString(long), maxCommentLength)
	wantEqual(t, "valid UTF-8", utf8.ValidString(long), true)
}
