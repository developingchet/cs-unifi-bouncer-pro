package capabilities

import (
	"testing"
)

// TestBouncerType asserts BouncerType == "cs-unifi-bouncer-pro"
// Rationale: this string is used verbatim in the LAPI /v1/usage-metrics
// payload `type` field. A rename/typo is a spec violation.
func TestBouncerType(t *testing.T) {
	expected := "cs-unifi-bouncer-pro"
	if BouncerType != expected {
		t.Errorf("BouncerType = %q, want %q", BouncerType, expected)
	}
}

// TestLayer asserts Layer == "network"
// Rationale: logged at startup; must stay "network", not "l3" or anything else.
func TestLayer(t *testing.T) {
	expected := "network"
	if Layer != expected {
		t.Errorf("Layer = %q, want %q", Layer, expected)
	}
}

// TestRemediationSupport asserts the declared compliance boundaries.
// Rationale: these are the declared compliance boundaries. If someone
// changes SupportsCaptcha to true without implementing it, the test catches it.
func TestRemediationSupport(t *testing.T) {
	t.Run("SupportsCaptcha", func(t *testing.T) {
		if SupportsCaptcha {
			t.Errorf("SupportsCaptcha = %v, want false", SupportsCaptcha)
		}
	})

	t.Run("SupportsAppSec", func(t *testing.T) {
		if SupportsAppSec {
			t.Errorf("SupportsAppSec = %v, want false", SupportsAppSec)
		}
	})
}
