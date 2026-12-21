package whitelist

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

// TestTMLItemsEqual_Symmetric tests that order doesn't matter.
func TestTMLItemsEqual_Symmetric(t *testing.T) {
	existing := []controller.TrafficMatchingListItem{
		{Value: "1.1.1.0/24"},
		{Value: "2.2.2.0/24"},
		{Value: "3.3.3.0/24"},
	}
	desired := []controller.TrafficMatchingListItem{
		{Value: "3.3.3.0/24"},
		{Value: "1.1.1.0/24"},
		{Value: "2.2.2.0/24"},
	}

	if !tmlItemsEqual(existing, desired) {
		t.Error("expected items to equal (order-independent)")
	}
}

// TestTMLItemsEqual_LengthMismatch tests that different lengths return false.
func TestTMLItemsEqual_LengthMismatch(t *testing.T) {
	existing := []controller.TrafficMatchingListItem{
		{Value: "1.1.1.0/24"},
		{Value: "2.2.2.0/24"},
	}
	desired := []controller.TrafficMatchingListItem{
		{Value: "1.1.1.0/24"},
		{Value: "2.2.2.0/24"},
		{Value: "3.3.3.0/24"},
	}

	if tmlItemsEqual(existing, desired) {
		t.Error("expected items to NOT equal (different lengths)")
	}
}

// TestTMLItemsEqual_Empty tests that empty lists are equal.
func TestTMLItemsEqual_Empty(t *testing.T) {
	existing := []controller.TrafficMatchingListItem{}
	desired := []controller.TrafficMatchingListItem{}

	if !tmlItemsEqual(existing, desired) {
		t.Error("expected empty items to be equal")
	}
}

// TestTMLItemsEqual_Single tests single element lists.
func TestTMLItemsEqual_Single(t *testing.T) {
	existing := []controller.TrafficMatchingListItem{{Value: "1.1.1.0/24"}}
	desired := []controller.TrafficMatchingListItem{{Value: "1.1.1.0/24"}}

	if !tmlItemsEqual(existing, desired) {
		t.Error("expected single items to match")
	}
}

// TestTMLItemsEqual_SingleMismatch tests single element mismatch.
func TestTMLItemsEqual_SingleMismatch(t *testing.T) {
	existing := []controller.TrafficMatchingListItem{{Value: "1.1.1.0/24"}}
	desired := []controller.TrafficMatchingListItem{{Value: "2.2.2.0/24"}}

	if tmlItemsEqual(existing, desired) {
		t.Error("expected single items to NOT match")
	}
}

// TestNewCloudflareProvider creates a provider and verifies defaults.
func TestNewCloudflareProvider(t *testing.T) {
	provider := NewCloudflareProvider("http://example.com/ipv4", "http://example.com/ipv6")

	if provider.IPv4URL != "http://example.com/ipv4" {
		t.Errorf("expected IPv4URL to be http://example.com/ipv4, got %s", provider.IPv4URL)
	}
	if provider.IPv6URL != "http://example.com/ipv6" {
		t.Errorf("expected IPv6URL to be http://example.com/ipv6, got %s", provider.IPv6URL)
	}
	if provider.HTTPClient == nil {
		t.Error("expected HTTPClient to be non-nil")
	}
}

// TestNewManager creates a manager and verifies it's properly initialized.
func TestNewManager(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"site1"}, provider, log)
	if mgr.ctrl != ctrl {
		t.Error("expected manager ctrl to be the mock controller")
	}
	if len(mgr.sites) != 1 {
		t.Errorf("expected 1 site, got %d", len(mgr.sites))
	}
	if mgr.provider != provider {
		t.Error("expected manager provider to be the mock provider")
	}
}

func TestSyncSite_PortFilterFailureDoesNotCreateBroadAllow(t *testing.T) {
	ctrl := testutil.NewMockController()
	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{
		{ID: "v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "1.1.1.0/24"}}},
		{ID: "v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "2001:db8::/32"}}},
	})
	ctrl.SetError("CreateTrafficMatchingList", errors.New("port TML rejected"))
	mgr := NewManager(ctrl, []string{"test-site"}, nil, zerolog.Nop())
	pairs := []ZonePairConfig{{SrcName: "External", DstName: "Dmz", SrcPorts: []int{443}}}
	if err := mgr.syncSite(context.Background(), "test-site", []string{"1.1.1.0/24"}, []string{"2001:db8::/32"}, pairs); err == nil {
		t.Fatal("expected port TML failure")
	}
	if got := ctrl.Calls("CreateZonePolicy"); got != 0 {
		t.Fatalf("created %d broad ALLOW policies after filter failed", got)
	}
}

func TestSyncSite_ResolvesZoneIDsPerSite(t *testing.T) {
	ctrl := testutil.NewMockController()
	for _, site := range []string{"one", "two"} {
		ctrl.SetZones(site, []controller.Zone{{ID: site + "-external", Name: "External"}, {ID: site + "-dmz", Name: "Dmz"}})
	}
	mgr := NewManager(ctrl, []string{"one", "two"}, nil, zerolog.Nop())
	pairs := []ZonePairConfig{{SrcName: "External", DstName: "Dmz"}}
	for _, site := range []string{"one", "two"} {
		if err := mgr.syncSite(context.Background(), site, []string{"1.1.1.0/24"}, []string{"2001:db8::/32"}, pairs); err != nil {
			t.Fatalf("site %s: %v", site, err)
		}
		policies, err := ctrl.ListZonePolicies(context.Background(), site)
		if err != nil || len(policies) != 2 {
			t.Fatalf("site %s policies = %+v, %v", site, policies, err)
		}
		for _, policy := range policies {
			if policy.SrcZone != site+"-external" || policy.DstZone != site+"-dmz" {
				t.Errorf("site %s policy has wrong zone IDs: %+v", site, policy)
			}
		}
	}
}

func TestSyncSite_DifferentSourcesHaveDistinctPolicyNames(t *testing.T) {
	ctrl := testutil.NewMockController()
	mgr := NewManager(ctrl, []string{"test-site"}, nil, zerolog.Nop())
	pairs := []ZonePairConfig{
		{SrcName: "External", DstName: "Dmz"},
		{SrcName: "VPN", DstName: "Dmz"},
	}
	if err := mgr.syncSite(context.Background(), "test-site", []string{"1.1.1.0/24"}, []string{"2001:db8::/32"}, pairs); err != nil {
		t.Fatal(err)
	}
	policies, err := ctrl.ListZonePolicies(context.Background(), "test-site")
	if err != nil || len(policies) != 4 {
		t.Fatalf("policies = %+v, %v", policies, err)
	}
	names := make(map[string]bool)
	for _, policy := range policies {
		if names[policy.Name] {
			t.Errorf("duplicate Cloudflare ALLOW policy name %q", policy.Name)
		}
		names[policy.Name] = true
	}
}

// TestEnsureTML_Creates verifies that a new TML is created when none exists.
func TestEnsureTML_Creates(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)

	// No TMLs exist initially
	ctx := context.Background()

	// Call ensureTML with new TML name
	items := []controller.TrafficMatchingListItem{
		{Type: "SUBNET", Value: "1.1.1.0/24"},
		{Type: "SUBNET", Value: "2.2.2.0/24"},
	}
	_, err := mgr.ensureTML(ctx, "test-site", "test-tml", "IPV4_ADDRESSES", items)
	if err != nil {
		t.Fatalf("ensureTML failed: %v", err)
	}

	// Verify CreateTrafficMatchingList was called
	if got := ctrl.Calls("CreateTrafficMatchingList"); got != 1 {
		t.Errorf("CreateTrafficMatchingList calls: got %d, want 1", got)
	}
}

// TestEnsureTML_NoUpdateWhenUnchanged verifies that no update is made when TML items match.
func TestEnsureTML_NoUpdateWhenUnchanged(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)

	// Pre-populate a TML with the same items we'll try to sync
	ctx := context.Background()
	initialTML := controller.TrafficMatchingList{
		ID:    "tml-123",
		Name:  "test-tml",
		Type:  "IPV4_ADDRESSES",
		Items: []controller.TrafficMatchingListItem{{Value: "1.1.1.0/24"}, {Value: "2.2.2.0/24"}},
	}
	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{initialTML})

	// Call ensureTML with matching items
	items := []controller.TrafficMatchingListItem{
		{Type: "SUBNET", Value: "1.1.1.0/24"},
		{Type: "SUBNET", Value: "2.2.2.0/24"},
	}
	_, err := mgr.ensureTML(ctx, "test-site", "test-tml", "IPV4_ADDRESSES", items)
	if err != nil {
		t.Fatalf("ensureTML failed: %v", err)
	}

	// Verify no UpdateTrafficMatchingList was called
	if got := ctrl.Calls("UpdateTrafficMatchingList"); got != 0 {
		t.Errorf("UpdateTrafficMatchingList calls: got %d, want 0 (no update)", got)
	}
}

// TestEnsureTML_UpdatesWhenChanged verifies that UpdateTrafficMatchingList is called when items differ.
func TestEnsureTML_UpdatesWhenChanged(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)

	// Pre-populate a TML with different items
	ctx := context.Background()
	initialTML := controller.TrafficMatchingList{
		ID:    "tml-123",
		Name:  "test-tml",
		Type:  "IPV4_ADDRESSES",
		Items: []controller.TrafficMatchingListItem{{Value: "1.1.1.0/24"}},
	}
	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{initialTML})

	// Call ensureTML with different items
	items := []controller.TrafficMatchingListItem{
		{Type: "SUBNET", Value: "1.1.1.0/24"},
		{Type: "SUBNET", Value: "2.2.2.0/24"},
	}
	_, err := mgr.ensureTML(ctx, "test-site", "test-tml", "IPV4_ADDRESSES", items)
	if err != nil {
		t.Fatalf("ensureTML failed: %v", err)
	}

	// Verify UpdateTrafficMatchingList was called
	if got := ctrl.Calls("UpdateTrafficMatchingList"); got != 1 {
		t.Errorf("UpdateTrafficMatchingList calls: got %d, want 1", got)
	}
}

// TestEnsureAllowPolicy_Creates verifies that a new ALLOW policy is created when none exists.
func TestEnsureAllowPolicy_Creates(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)

	ctx := context.Background()
	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Internal",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-internal",
	}

	// No policies exist initially
	_, err := mgr.ensureAllowPolicy(ctx, "test-site", pair, "tml-123", "", "", "", "IPV4", "test-allow-policy", nil)
	if err != nil {
		t.Fatalf("ensureAllowPolicy failed: %v", err)
	}

	// Verify CreateZonePolicy was called
	if got := ctrl.Calls("CreateZonePolicy"); got != 1 {
		t.Errorf("CreateZonePolicy calls: got %d, want 1", got)
	}
}

// TestEnsureAllowPolicy_TMLIDPopulated verifies that the created policy has TrafficMatchingListIDs set.
func TestEnsureAllowPolicy_TMLIDPopulated(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)

	ctx := context.Background()
	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Internal",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-internal",
	}

	// Get the created policy from mock's policies list after CreateZonePolicy
	// We need to verify the policy struct passed to CreateZonePolicy has correct TML ID
	_, err := mgr.ensureAllowPolicy(ctx, "test-site", pair, "tml-123", "", "", "", "IPV4", "test-allow-policy", nil)
	if err != nil {
		t.Fatalf("ensureAllowPolicy failed: %v", err)
	}

	// Check the created policy
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("expected 1 policy, got %d", len(policies))
	}

	policy := policies[0]
	if len(policy.TrafficMatchingListIDs) != 1 {
		t.Errorf("policy.TrafficMatchingListIDs: got len %d, want 1", len(policy.TrafficMatchingListIDs))
	}
	if policy.TrafficMatchingListIDs[0] != "tml-123" {
		t.Errorf("policy.TrafficMatchingListIDs[0]: got %q, want %q", policy.TrafficMatchingListIDs[0], "tml-123")
	}
	if policy.ConnectionStateFilter != nil {
		t.Errorf("policy.ConnectionStateFilter: got %v, want nil (All states)", policy.ConnectionStateFilter)
	}
}

// TestEnsureAllowPolicy_NoOpWhenCurrent verifies that no update is made when policy exists with correct TML.
func TestEnsureAllowPolicy_NoOpWhenCurrent(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)

	ctx := context.Background()
	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Internal",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-internal",
	}

	// Pre-create a policy with the correct TML ID
	existingPolicy := controller.ZonePolicy{
		ID:                     "policy-123",
		Name:                   "test-allow-policy",
		Enabled:                true,
		Action:                 "ALLOW",
		AllowReturnTraffic:     true,
		Description:            whitelistDescription,
		SrcZone:                "zone-external",
		DstZone:                "zone-internal",
		IPVersion:              "IPV4",
		TrafficMatchingListIDs: []string{"tml-123"},
		ConnectionStateFilter:  nil,
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{existingPolicy})

	_, err := mgr.ensureAllowPolicy(ctx, "test-site", pair, "tml-123", "", "", "", "IPV4", "test-allow-policy", []controller.ZonePolicy{existingPolicy})
	if err != nil {
		t.Fatalf("ensureAllowPolicy failed: %v", err)
	}

	// Verify no UpdateZonePolicy was called
	if got := ctrl.Calls("UpdateZonePolicy"); got != 0 {
		t.Errorf("UpdateZonePolicy calls: got %d, want 0 (no update)", got)
	}
}

func TestEnsureAllowPolicyRepairsDisabledPolicy(t *testing.T) {
	ctrl := testutil.NewMockController()
	mgr := NewManager(ctrl, []string{"test-site"}, nil, zerolog.Nop())
	pair := ZonePairConfig{SrcZoneID: "source", DstZoneID: "destination"}
	existing := controller.ZonePolicy{
		ID: "policy-1", Name: "test-allow-policy", Enabled: false,
		Action: "ALLOW", AllowReturnTraffic: true, Description: whitelistDescription,
		SrcZone: "source", DstZone: "destination", IPVersion: "IPV4",
		TrafficMatchingListIDs: []string{"tml-1"},
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{existing})
	if _, err := mgr.ensureAllowPolicy(context.Background(), "test-site", pair, "tml-1", "", "", "", "IPV4", existing.Name, []controller.ZonePolicy{existing}); err != nil {
		t.Fatal(err)
	}
	policies, err := ctrl.ListZonePolicies(context.Background(), "test-site")
	if err != nil || len(policies) != 1 || !policies[0].Enabled {
		t.Fatalf("disabled allow policy was not repaired: %+v, %v", policies, err)
	}
}

// TestEnsureAllowPolicy_UpdatesWhenTMLChanged verifies that UpdateZonePolicy is called when TML ID differs.
func TestEnsureAllowPolicy_UpdatesWhenTMLChanged(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)

	ctx := context.Background()
	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Internal",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-internal",
	}

	// Pre-create a policy with wrong TML ID
	existingPolicy := controller.ZonePolicy{
		ID:                     "policy-123",
		Name:                   "test-allow-policy",
		Enabled:                true,
		Action:                 "ALLOW",
		SrcZone:                "zone-external",
		DstZone:                "zone-internal",
		IPVersion:              "IPV4",
		TrafficMatchingListIDs: []string{"old-tml-id"}, // Wrong TML
		ConnectionStateFilter:  nil,
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{existingPolicy})

	_, err := mgr.ensureAllowPolicy(ctx, "test-site", pair, "new-tml-id", "", "", "", "IPV4", "test-allow-policy", []controller.ZonePolicy{existingPolicy})
	if err != nil {
		t.Fatalf("ensureAllowPolicy failed: %v", err)
	}

	// Verify UpdateZonePolicy was called
	if got := ctrl.Calls("UpdateZonePolicy"); got != 1 {
		t.Errorf("UpdateZonePolicy calls: got %d, want 1", got)
	}

	// Verify the updated policy has the correct TML ID
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("expected 1 policy, got %d", len(policies))
	}
	if policies[0].TrafficMatchingListIDs[0] != "new-tml-id" {
		t.Errorf("updated policy TML ID: got %q, want %q", policies[0].TrafficMatchingListIDs[0], "new-tml-id")
	}
}

// TestTMLItemsEqual_Match tests matching items in different order.
func TestTMLItemsEqual_Match(t *testing.T) {
	existing := []controller.TrafficMatchingListItem{
		{Value: "1.1.1.0/24"},
		{Value: "2.2.2.0/24"},
	}
	desired := []controller.TrafficMatchingListItem{
		{Value: "2.2.2.0/24"},
		{Value: "1.1.1.0/24"},
	}

	if !tmlItemsEqual(existing, desired) {
		t.Error("expected items to match (different order)")
	}
}

// TestEnsureTML_Creates_PortTML verifies a PORTS TML is created correctly.
func TestEnsureTML_Creates_PortTML(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	portItems := []controller.TrafficMatchingListItem{
		{Type: "PORT_NUMBER", Value: "80"},
		{Type: "PORT_NUMBER", Value: "443"},
	}
	tml, err := mgr.ensureTML(ctx, "test-site", "test-ports-tml", "PORTS", portItems)
	if err != nil {
		t.Fatalf("ensureTML failed: %v", err)
	}
	if tml.ID == "" {
		t.Error("expected non-empty TML ID")
	}
	if ctrl.Calls("CreateTrafficMatchingList") != 1 {
		t.Errorf("CreateTrafficMatchingList calls: got %d, want 1", ctrl.Calls("CreateTrafficMatchingList"))
	}
}

// TestEnsureAllowPolicy_WithSrcDstPorts_Creates verifies port TML IDs are set on the created policy.
func TestEnsureAllowPolicy_WithSrcDstPorts_Creates(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Internal",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-internal",
	}

	_, err := mgr.ensureAllowPolicy(ctx, "test-site", pair, "tml-ip-123", "tml-src-port-1", "tml-dst-port-2", "", "IPV4", "test-allow-policy", nil)
	if err != nil {
		t.Fatalf("ensureAllowPolicy failed: %v", err)
	}

	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("expected 1 policy, got %d", len(policies))
	}
	if policies[0].SrcPortTMLID != "tml-src-port-1" {
		t.Errorf("SrcPortTMLID: got %q, want %q", policies[0].SrcPortTMLID, "tml-src-port-1")
	}
	if policies[0].DstPortTMLID != "tml-dst-port-2" {
		t.Errorf("DstPortTMLID: got %q, want %q", policies[0].DstPortTMLID, "tml-dst-port-2")
	}
}

// TestEnsureAllowPolicy_WithPorts_NoOpWhenCurrent verifies no update when port TML IDs match.
func TestEnsureAllowPolicy_WithPorts_NoOpWhenCurrent(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Internal",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-internal",
	}

	existingPolicy := controller.ZonePolicy{
		ID:                     "policy-123",
		Name:                   "test-allow-policy",
		Enabled:                true,
		Action:                 "ALLOW",
		AllowReturnTraffic:     true,
		Description:            whitelistDescription,
		SrcZone:                "zone-external",
		DstZone:                "zone-internal",
		IPVersion:              "IPV4",
		TrafficMatchingListIDs: []string{"tml-ip-123"},
		SrcPortTMLID:           "tml-src-port-1",
		DstPortTMLID:           "tml-dst-port-2",
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{existingPolicy})

	_, err := mgr.ensureAllowPolicy(ctx, "test-site", pair, "tml-ip-123", "tml-src-port-1", "tml-dst-port-2", "", "IPV4", "test-allow-policy", []controller.ZonePolicy{existingPolicy})
	if err != nil {
		t.Fatalf("ensureAllowPolicy failed: %v", err)
	}

	if got := ctrl.Calls("UpdateZonePolicy"); got != 0 {
		t.Errorf("UpdateZonePolicy calls: got %d, want 0 (no update)", got)
	}
}

func TestSyncWithIPv6OffRemovesIPv6Objects(t *testing.T) {
	ctrl := testutil.NewMockController()
	ctrl.RefuseReferencedListDeletes()
	mgr := NewManager(ctrl, []string{"test-site"}, NewCloudflareProvider("", ""), zerolog.Nop())
	mgr.SetIPv6(false)
	ctx := context.Background()

	// An earlier run with IPv6 on left the IPv6 list and ALLOW policy.
	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "1.1.1.0/24"}}},
		{ID: "tml-v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "2606:4700::/32"}}},
	})
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{{
		ID: "allow-v6", Name: "crowdsec-whitelist-cloudflare-External-Dmz-v6", Description: whitelistDescription,
		Action: "ALLOW", Enabled: true, SrcZone: "zone-external", DstZone: "zone-dmz", IPVersion: "IPV6",
		TrafficMatchingListIDs: []string{"tml-v6"},
	}})
	pairs := []ZonePairConfig{
		{SrcName: "External", DstName: "Dmz", SrcZoneID: "zone-external", DstZoneID: "zone-dmz"},
		// Only IPv6 destinations: nothing to allow with IPv6 off.
		{SrcName: "External", DstName: "Internal", SrcZoneID: "zone-external", DstZoneID: "zone-internal", DstIPs: []string{"2001:db8::10"}},
	}

	if err := mgr.syncSite(ctx, "test-site", []string{"1.1.1.0/24"}, nil, pairs); err != nil {
		t.Fatalf("syncSite: %v", err)
	}

	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 1 || policies[0].Name != "crowdsec-whitelist-cloudflare-External-Dmz-v4" {
		t.Errorf("policies = %+v, want only the External->Dmz IPv4 ALLOW", policies)
	}
	tmls, err := ctrl.ListTrafficMatchingLists(ctx, "test-site")
	if err != nil {
		t.Fatal(err)
	}
	for _, tml := range tmls {
		if strings.Contains(tml.Name, "v6") {
			t.Errorf("IPv6 list %s kept with IPv6 off", tml.Name)
		}
	}
}

func TestSyncWithIPv6OffDoesNotFetchIPv6(t *testing.T) {
	ctrl := testutil.NewMockController()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("1.1.1.0/24\n"))
	}))
	defer srv.Close()
	// A plain-http IPv6 URL is refused, so the sync fails only if it is fetched.
	provider := NewCloudflareProvider(srv.URL+"/ips-v4", "http://127.0.0.1:1/ips-v6")
	provider.HTTPClient = srv.Client()
	mgr := NewManager(ctrl, []string{"test-site"}, provider, zerolog.Nop())
	mgr.SetIPv6(false)

	if err := mgr.Sync(context.Background(), nil); err != nil {
		t.Fatalf("Sync with IPv6 off: %v", err)
	}
}

// TestSyncSite_OrphanPolicy_IsDeleted verifies that a bouncer-managed policy whose
// zone pair has been removed from config is deleted during the orphan sweep.
func TestSyncSite_OrphanPolicy_IsDeleted(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")
	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	// Pre-populate IP TMLs so ensureTML finds them without creating new ones.
	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Value: "1.1.1.0/24"}}},
		{ID: "tml-v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Value: "2606:4700::/32"}}},
	})

	// Orphaned policy: was created when External→Dmz was configured, but that pair is now removed.
	orphan := controller.ZonePolicy{
		ID:                     "orphan-v4-id",
		Name:                   "crowdsec-whitelist-cloudflare-External-Dmz-v4",
		Description:            "Managed by cs-unifi-bouncer-pro. Cloudflare whitelist. Do not edit manually.",
		Action:                 "ALLOW",
		Enabled:                true,
		SrcZone:                "zone-external",
		DstZone:                "zone-dmz",
		IPVersion:              "IPV4",
		TrafficMatchingListIDs: []string{"tml-v4"},
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{orphan})

	// Sync with no zone pairs (zone pair removed from config).
	err := mgr.syncSite(ctx, "test-site", []string{"1.1.1.0/24"}, []string{"2606:4700::/32"}, nil)
	if err != nil {
		t.Fatalf("syncSite failed: %v", err)
	}

	if got := ctrl.Calls("DeleteZonePolicy"); got != 1 {
		t.Errorf("DeleteZonePolicy calls: got %d, want 1 (orphan must be deleted)", got)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	if len(policies) != 0 {
		t.Errorf("expected 0 policies after orphan sweep, got %d", len(policies))
	}
}

// TestSyncSite_DuplicateNamedPolicy_OldOrphanDeleted verifies that when two policies
// share the same name but only one is actively managed (by ID), the unmanaged duplicate
// is deleted. This is the ID-based tracking fix for the orphan cleanup bug.
func TestSyncSite_DuplicateNamedPolicy_OldOrphanDeleted(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")
	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Value: "1.1.1.0/24"}}},
		{ID: "tml-v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Value: "2606:4700::/32"}}},
	})

	const policyName = "crowdsec-whitelist-cloudflare-External-Dmz-v4"
	const managedDesc = "Managed by cs-unifi-bouncer-pro. Cloudflare whitelist. Do not edit manually."

	// Simulate two policies with the same name: the active managed one (found first
	// by ensureAllowPolicy) and an old stale duplicate with a different ID.
	active := controller.ZonePolicy{
		ID:                     "active-id",
		Name:                   policyName,
		Description:            managedDesc,
		Action:                 "ALLOW",
		AllowReturnTraffic:     true,
		Enabled:                true,
		SrcZone:                "zone-external",
		DstZone:                "zone-dmz",
		IPVersion:              "IPV4",
		TrafficMatchingListIDs: []string{"tml-v4"},
	}
	stale := controller.ZonePolicy{
		ID:                     "stale-id",
		Name:                   policyName,
		Description:            managedDesc,
		Action:                 "ALLOW",
		AllowReturnTraffic:     true,
		Enabled:                true,
		SrcZone:                "zone-external",
		DstZone:                "zone-dmz",
		IPVersion:              "IPV4",
		TrafficMatchingListIDs: []string{"tml-v4"},
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{active, stale})

	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Dmz",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-dmz",
	}
	err := mgr.syncSite(ctx, "test-site", []string{"1.1.1.0/24"}, []string{"2606:4700::/32"}, []ZonePairConfig{pair})
	if err != nil {
		t.Fatalf("syncSite failed: %v", err)
	}

	// The stale duplicate must be deleted; the active policy must be kept.
	if got := ctrl.Calls("DeleteZonePolicy"); got != 1 {
		t.Errorf("DeleteZonePolicy calls: got %d, want 1 (stale duplicate must be deleted)", got)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	// After orphan sweep, only one policy (the active one) should remain.
	// The mock's DeleteZonePolicy removes by ID, so active-id should still be present.
	found := false
	for _, p := range policies {
		if p.ID == "active-id" {
			found = true
		}
		if p.ID == "stale-id" {
			t.Errorf("stale policy (stale-id) was not deleted by orphan sweep")
		}
	}
	if !found {
		t.Errorf("active policy (active-id) was incorrectly deleted")
	}
}

// TestSyncSite_ReturnMirror_KeptForManagedPolicy verifies that (Return) mirror policies
// auto-created by UniFi are preserved for managed forward policies and deleted for orphans.
func TestSyncSite_ReturnMirror_KeptForManagedPolicy(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")
	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Value: "1.1.1.0/24"}}},
		{ID: "tml-v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Value: "2606:4700::/32"}}},
	})

	const managedDesc = "Managed by cs-unifi-bouncer-pro. Cloudflare whitelist. Do not edit manually."

	// Active managed policy + its UniFi-auto-created Return mirror.
	active := controller.ZonePolicy{
		ID: "active-id", Name: "crowdsec-whitelist-cloudflare-External-Dmz-v4",
		Description: managedDesc, Action: "ALLOW", AllowReturnTraffic: true, Enabled: true,
		SrcZone: "zone-external", DstZone: "zone-dmz", IPVersion: "IPV4",
		TrafficMatchingListIDs: []string{"tml-v4"},
	}
	activeReturn := controller.ZonePolicy{
		ID: "active-return-id", Name: "crowdsec-whitelist-cloudflare-External-Dmz-v4 (Return)",
		Action: "ALLOW", Enabled: true,
		SrcZone: "zone-dmz", DstZone: "zone-external", IPVersion: "IPV4",
	}
	// Orphaned Return mirror for a policy that is no longer in config.
	orphanReturn := controller.ZonePolicy{
		ID: "orphan-return-id", Name: "crowdsec-whitelist-cloudflare-External-Old-v4 (Return)",
		Action: "ALLOW", Enabled: true,
		SrcZone: "zone-old", DstZone: "zone-external", IPVersion: "IPV4",
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{active, activeReturn, orphanReturn})

	pair := ZonePairConfig{SrcName: "External", DstName: "Dmz", SrcZoneID: "zone-external", DstZoneID: "zone-dmz"}
	err := mgr.syncSite(ctx, "test-site", []string{"1.1.1.0/24"}, []string{"2606:4700::/32"}, []ZonePairConfig{pair})
	if err != nil {
		t.Fatalf("syncSite failed: %v", err)
	}

	// Only the orphaned Return mirror should be deleted; the active Return mirror kept.
	if got := ctrl.Calls("DeleteZonePolicy"); got != 1 {
		t.Errorf("DeleteZonePolicy calls: got %d, want 1 (only orphan Return mirror deleted)", got)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	ids := make(map[string]bool)
	for _, p := range policies {
		ids[p.ID] = true
	}
	if !ids["active-return-id"] {
		t.Error("active Return mirror was incorrectly deleted")
	}
	if ids["orphan-return-id"] {
		t.Error("orphaned Return mirror was not deleted")
	}
}

// TestEnsureAllowPolicy_WithPorts_UpdatesWhenChanged verifies that when portFilter
// IDs change on an existing policy, the policy is deleted and recreated (not PUT),
// because the UniFi PUT endpoint does not accept portFilter in the request body.
func TestEnsureAllowPolicy_WithPorts_UpdatesWhenChanged(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")

	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Internal",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-internal",
	}

	existingPolicy := controller.ZonePolicy{
		ID:                     "policy-123",
		Name:                   "test-allow-policy",
		Enabled:                true,
		Action:                 "ALLOW",
		SrcZone:                "zone-external",
		DstZone:                "zone-internal",
		IPVersion:              "IPV4",
		TrafficMatchingListIDs: []string{"tml-ip-123"},
		SrcPortTMLID:           "old-src-port-tml",
		DstPortTMLID:           "",
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{existingPolicy})

	_, err := mgr.ensureAllowPolicy(ctx, "test-site", pair, "tml-ip-123", "new-src-port-tml", "new-dst-port-tml", "", "IPV4", "test-allow-policy", []controller.ZonePolicy{existingPolicy})
	if err != nil {
		t.Fatalf("ensureAllowPolicy failed: %v", err)
	}

	// portFilter changed → must use delete+recreate, not PUT
	if got := ctrl.Calls("UpdateZonePolicy"); got != 0 {
		t.Errorf("UpdateZonePolicy calls: got %d, want 0 (portFilter change requires delete+recreate, not PUT)", got)
	}
	if got := ctrl.Calls("DeleteZonePolicy"); got != 1 {
		t.Errorf("DeleteZonePolicy calls: got %d, want 1", got)
	}
	if got := ctrl.Calls("CreateZonePolicy"); got != 1 {
		t.Errorf("CreateZonePolicy calls: got %d, want 1", got)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("expected 1 policy after recreate, got %d", len(policies))
	}
	if policies[0].SrcPortTMLID != "new-src-port-tml" {
		t.Errorf("recreated SrcPortTMLID: got %q, want %q", policies[0].SrcPortTMLID, "new-src-port-tml")
	}
	if policies[0].DstPortTMLID != "new-dst-port-tml" {
		t.Errorf("recreated DstPortTMLID: got %q, want %q", policies[0].DstPortTMLID, "new-dst-port-tml")
	}
}

// TestSyncSite_DstIPs_CreatesDstIPTML verifies the end-to-end path that was
// broken by the DstIPs bug: when a ZonePairConfig has DstIPs, syncSite must
// create a destination IP TML and set DstIPTMLID on the resulting ALLOW policy.
// This is the integration coverage gap that allowed the bug to ship undetected.
func TestSyncSite_DstIPs_CreatesDstIPTML(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")
	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	// Pre-populate the shared Cloudflare IP TMLs.
	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "1.1.1.0/24"}}},
		{ID: "tml-v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "2606:4700::/32"}}},
	})

	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Dmz",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-dmz",
		DstPorts:  []int{443},
		DstIPs:    []string{"10.0.5.251"}, // IPv4 only
	}

	err := mgr.syncSite(ctx, "test-site", []string{"1.1.1.0/24"}, []string{"2606:4700::/32"}, []ZonePairConfig{pair})
	if err != nil {
		t.Fatalf("syncSite failed: %v", err)
	}

	// A destination IP TML must have been created for the IPv4 address.
	tmls, err := ctrl.ListTrafficMatchingLists(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListTrafficMatchingLists failed: %v", err)
	}
	var dstIPTML *controller.TrafficMatchingList
	for i := range tmls {
		if tmls[i].Name == "crowdsec-whitelist-cloudflare-dstips-External-Dmz-v4" {
			dstIPTML = &tmls[i]
			break
		}
	}
	if dstIPTML == nil {
		t.Fatal("expected dstips-External-Dmz-v4 TML to be created, but it was not found")
	}
	if len(dstIPTML.Items) != 1 || dstIPTML.Items[0].Value != "10.0.5.251" {
		t.Errorf("dstips TML items: got %v, want [{10.0.5.251}]", dstIPTML.Items)
	}

	// The v4 ALLOW policy must have DstIPTMLID set to the destination IP TML.
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	var v4Policy *controller.ZonePolicy
	for i := range policies {
		if policies[i].Name == "crowdsec-whitelist-cloudflare-External-Dmz-v4" {
			v4Policy = &policies[i]
			break
		}
	}
	if v4Policy == nil {
		t.Fatal("expected v4 ALLOW policy to be created")
	}
	if v4Policy.DstIPTMLID == "" {
		t.Error("v4 ALLOW policy DstIPTMLID is empty — destination IP filter was not applied")
	}
	if v4Policy.DstIPTMLID != dstIPTML.ID {
		t.Errorf("v4 policy DstIPTMLID: got %q, want %q", v4Policy.DstIPTMLID, dstIPTML.ID)
	}

	// No v6 ALLOW policy: the destination is IPv4 only, and UniFi rejects an IPv6
	// policy with an IPv4 destination list.
	for i := range policies {
		if policies[i].Name == "crowdsec-whitelist-cloudflare-External-Dmz-v6" {
			t.Fatalf("v6 ALLOW policy created for an IPv4-only destination (DstIPTMLID %q)", policies[i].DstIPTMLID)
		}
	}
}

// TestSyncSite_DstIPs_SingleFamilyRemovesOtherFamilyPolicy: a v6 ALLOW policy
// for a pair now limited to IPv4 destination IPs is removed, and a pair without
// destination IPs keeps both families.
func TestSyncSite_DstIPs_SingleFamilyRemovesOtherFamilyPolicy(t *testing.T) {
	ctrl := testutil.NewMockController()
	mgr := NewManager(ctrl, []string{"s"}, NewCloudflareProvider("", ""), zerolog.Nop())
	ctx := context.Background()
	ctrl.SetTMLs("s", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "1.1.1.0/24"}}},
		{ID: "tml-v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "2606:4700::/32"}}},
	})
	unscoped := ZonePairConfig{SrcName: "External", DstName: "Dmz", SrcZoneID: "z-ext", DstZoneID: "z-dmz", DstPorts: []int{443}}
	scoped := unscoped
	scoped.DstIPs = []string{"10.0.5.251"}
	open := ZonePairConfig{SrcName: "External", DstName: "Internal", SrcZoneID: "z-ext", DstZoneID: "z-int", DstPorts: []int{443}}
	v4, v6 := []string{"1.1.1.0/24"}, []string{"2606:4700::/32"}

	if err := mgr.syncSite(ctx, "s", v4, v6, []ZonePairConfig{unscoped}); err != nil {
		t.Fatalf("first syncSite: %v", err)
	}
	if err := mgr.syncSite(ctx, "s", v4, v6, []ZonePairConfig{scoped, open}); err != nil {
		t.Fatalf("second syncSite: %v", err)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "s")
	if err != nil {
		t.Fatalf("ListZonePolicies: %v", err)
	}
	have := map[string]bool{}
	for _, p := range policies {
		have[p.Name] = true
	}
	for _, want := range []string{
		"crowdsec-whitelist-cloudflare-External-Dmz-v4",
		"crowdsec-whitelist-cloudflare-External-Internal-v4",
		"crowdsec-whitelist-cloudflare-External-Internal-v6",
	} {
		if !have[want] {
			t.Errorf("missing policy %s (have %v)", want, have)
		}
	}
	if have["crowdsec-whitelist-cloudflare-External-Dmz-v6"] {
		t.Error("v6 ALLOW policy for the IPv4-only destination was not removed")
	}
}

// TestEnsureAllowPolicy_DstIPTMLID_ChangeTriggerRecreate verifies that changing
// DstIPTMLID on an existing policy triggers delete+recreate (not PUT), because
// the UniFi PUT endpoint does not accept destination trafficFilter changes.
func TestEnsureAllowPolicy_DstIPTMLID_ChangeTriggerRecreate(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	provider := NewCloudflareProvider("", "")
	mgr := NewManager(ctrl, []string{"test-site"}, provider, log)
	ctx := context.Background()

	pair := ZonePairConfig{
		SrcName:   "External",
		DstName:   "Dmz",
		SrcZoneID: "zone-external",
		DstZoneID: "zone-dmz",
	}

	existingPolicy := controller.ZonePolicy{
		ID:                     "policy-123",
		Name:                   "test-allow-policy",
		Enabled:                true,
		Action:                 "ALLOW",
		SrcZone:                "zone-external",
		DstZone:                "zone-dmz",
		IPVersion:              "IPV4",
		TrafficMatchingListIDs: []string{"tml-ip-123"},
		DstIPTMLID:             "old-dst-ip-tml",
	}
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{existingPolicy})

	_, err := mgr.ensureAllowPolicy(ctx, "test-site", pair, "tml-ip-123", "", "", "new-dst-ip-tml", "IPV4", "test-allow-policy", []controller.ZonePolicy{existingPolicy})
	if err != nil {
		t.Fatalf("ensureAllowPolicy failed: %v", err)
	}

	// DstIPTMLID changed → must use delete+recreate, not PUT.
	if got := ctrl.Calls("UpdateZonePolicy"); got != 0 {
		t.Errorf("UpdateZonePolicy calls: got %d, want 0 (DstIPTMLID change requires delete+recreate)", got)
	}
	if got := ctrl.Calls("DeleteZonePolicy"); got != 1 {
		t.Errorf("DeleteZonePolicy calls: got %d, want 1", got)
	}
	if got := ctrl.Calls("CreateZonePolicy"); got != 1 {
		t.Errorf("CreateZonePolicy calls: got %d, want 1", got)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("expected 1 policy after recreate, got %d", len(policies))
	}
	if policies[0].DstIPTMLID != "new-dst-ip-tml" {
		t.Errorf("recreated DstIPTMLID: got %q, want %q", policies[0].DstIPTMLID, "new-dst-ip-tml")
	}
}

// TestDrain_DeletesAllWhitelistObjects verifies that Drain removes all
// crowdsec-whitelist-cloudflare-* policies and TMLs while leaving unrelated
// objects (ban policies, ban TMLs) intact. This covers the case where
// CLOUDFLARE_WHITELIST_ENABLED is set to false after the feature was active.
func TestDrainSkipsPoliciesOnLegacyFirewallSite(t *testing.T) {
	ctrl := testutil.NewMockController()
	mgr := NewManager(ctrl, []string{"test-site"}, nil, zerolog.Nop())
	ctrl.SetError("ListZonePolicies", &controller.ErrBadRequest{
		Body: `{"statusCode":400,"code":"api.firewall.zone-based-firewall-not-configured","message":"Zone Based Firewall is not configured"}`,
	})
	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{{ID: "tml-v4", Name: TMLNameV4}})

	if err := mgr.Drain(context.Background()); err != nil {
		t.Fatalf("Drain on a legacy-firewall site: %v", err)
	}
	if got := ctrl.Calls("DeleteTrafficMatchingList"); got != 1 {
		t.Errorf("DeleteTrafficMatchingList calls: got %d, want 1", got)
	}
}

// legacySites is a controller on which the named sites have no zones.
type legacySites struct {
	*testutil.MockController
	sites []string
}

func (c legacySites) ListZonePolicies(ctx context.Context, site string) ([]controller.ZonePolicy, error) {
	if slices.Contains(c.sites, site) {
		return nil, &controller.ErrBadRequest{
			Body: `{"statusCode":400,"code":"api.firewall.zone-based-firewall-not-configured","message":"Zone Based Firewall is not configured"}`,
		}
	}
	return c.MockController.ListZonePolicies(ctx, site)
}

func TestSyncLeavesLegacyFirewallSitesAlone(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.1.1.0/24\n"))
	}))
	defer srv.Close()
	provider := NewCloudflareProvider(srv.URL, srv.URL)
	provider.HTTPClient = srv.Client()
	pair := ZonePairConfig{SrcName: "External", DstName: "Dmz", SrcZoneID: "zone-external", DstZoneID: "zone-dmz"}
	branchOnly := pair
	branchOnly.Site = "branch"

	tests := []struct {
		name    string
		legacy  []string
		pairs   []ZonePairConfig
		wantErr error
		want    map[string]bool // sites that get the address list
	}{
		{"one of two sites", []string{"branch"}, []ZonePairConfig{pair}, nil, map[string]bool{"default": true}},
		{"every site", []string{"default", "branch"}, []ZonePairConfig{pair}, ErrNoZoneFirewall, nil},
		{"the only site with a pair", []string{"branch"}, []ZonePairConfig{branchOnly}, ErrNoZoneFirewall, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := legacySites{testutil.NewMockController(), tt.legacy}
			mgr := NewManager(ctrl, []string{"default", "branch"}, provider, zerolog.Nop())
			mgr.SetIPv6(false)
			if err := mgr.Sync(context.Background(), tt.pairs); !errors.Is(err, tt.wantErr) {
				t.Fatalf("Sync = %v, want %v", err, tt.wantErr)
			}
			for _, site := range []string{"default", "branch"} {
				lists, err := ctrl.ListTrafficMatchingLists(context.Background(), site)
				if err != nil {
					t.Fatal(err)
				}
				if got := len(lists) > 0; got != tt.want[site] {
					t.Errorf("site %s has lists: %v, want %v", site, got, tt.want[site])
				}
			}
		})
	}
}

func TestDrainReportsOtherPolicyListErrors(t *testing.T) {
	ctrl := testutil.NewMockController()
	mgr := NewManager(ctrl, []string{"test-site"}, nil, zerolog.Nop())
	ctrl.SetError("ListZonePolicies", &controller.ErrBadRequest{Body: `{"code":"api.err.Invalid"}`})

	if err := mgr.Drain(context.Background()); err == nil {
		t.Fatal("Drain hid a failed policy listing")
	}
}

func TestDrain_DeletesAllWhitelistObjects(t *testing.T) {
	ctrl := testutil.NewMockController()
	log := zerolog.Nop()
	// nil provider — Drain does not fetch Cloudflare IPs.
	mgr := NewManager(ctrl, []string{"test-site"}, nil, log)
	ctx := context.Background()

	const managedDesc = "Managed by cs-unifi-bouncer-pro. Cloudflare whitelist. Do not edit manually."
	ctrl.SetPolicies("test-site", []controller.ZonePolicy{
		{ID: "p-v4", Name: "crowdsec-whitelist-cloudflare-External-Dmz-v4", Description: managedDesc, Action: "ALLOW"},
		{ID: "p-v6", Name: "crowdsec-whitelist-cloudflare-External-Dmz-v6", Description: managedDesc, Action: "ALLOW"},
		// UniFi-derived Return mirror of p-v4: the controller refuses to delete
		// it directly and removes it with its base.
		{ID: "p-ret", Name: "crowdsec-whitelist-cloudflare-External-Dmz-v4 (Return)", Action: "ALLOW"},
		// Mirror whose base is gone: deleted.
		{ID: "p-ret-orphan", Name: "crowdsec-whitelist-cloudflare-External-Old-v4 (Return)", Action: "ALLOW"},
		// Same prefix without the bouncer's description: not ours.
		{ID: "p-user", Name: "crowdsec-whitelist-cloudflare-mine", Action: "ALLOW"},
		// Non-whitelist block policy — must be preserved.
		{ID: "p-block", Name: "crowdsec-ban-External-Dmz-v4-0", Action: "BLOCK"},
	})
	ctrl.SetTMLs("test-site", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4},
		{ID: "tml-v6", Name: TMLNameV6},
		{ID: "tml-ports", Name: "crowdsec-whitelist-cloudflare-srcports-External-Dmz"},
		// Non-whitelist ban TML — must be preserved.
		{ID: "tml-ban", Name: "crowdsec-v4-shard-0"},
	})

	if err := mgr.Drain(ctx); err != nil {
		t.Fatalf("Drain failed: %v", err)
	}

	// v4, v6 and the orphaned mirror are deleted; the mock does not remove a
	// mirror with its base, so p-ret stays listed here.
	if got := ctrl.Calls("DeleteZonePolicy"); got != 3 {
		t.Errorf("DeleteZonePolicy calls: got %d, want 3", got)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListZonePolicies failed: %v", err)
	}
	var kept []string
	for _, p := range policies {
		kept = append(kept, p.ID)
	}
	if want := []string{"p-ret", "p-user", "p-block"}; !slices.Equal(kept, want) {
		t.Errorf("policies left: %v, want %v", kept, want)
	}

	// 3 whitelist TMLs deleted (v4, v6, srcports); 1 ban TML kept.
	if got := ctrl.Calls("DeleteTrafficMatchingList"); got != 3 {
		t.Errorf("DeleteTrafficMatchingList calls: got %d, want 3", got)
	}
	tmls, err := ctrl.ListTrafficMatchingLists(ctx, "test-site")
	if err != nil {
		t.Fatalf("ListTrafficMatchingLists failed: %v", err)
	}
	if len(tmls) != 1 || tmls[0].ID != "tml-ban" {
		t.Errorf("expected only ban TML to remain, got %+v", tmls)
	}
}

// TestSyncSite_WrongOrderStillSweeps: an allow policy that follows a block is
// reported, but stale whitelist policies are still removed.
func TestSyncSite_WrongOrderStillSweeps(t *testing.T) {
	ctrl := testutil.NewMockController()
	mgr := NewManager(ctrl, []string{"s"}, NewCloudflareProvider("", ""), zerolog.Nop())
	ctx := context.Background()
	idx := func(i int) *int { return &i }
	ctrl.SetTMLs("s", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "1.1.1.0/24"}}},
		{ID: "tml-v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "2606:4700::/32"}}},
	})
	allow := func(id, name, ipVersion, tml string, index int) controller.ZonePolicy {
		return controller.ZonePolicy{ID: id, Name: name, Enabled: true, Action: "ALLOW", AllowReturnTraffic: true,
			SrcZone: "z-ext", DstZone: "z-dmz", IPVersion: ipVersion, Description: whitelistDescription,
			TrafficMatchingListIDs: []string{tml}, Index: idx(index)}
	}
	ctrl.SetPolicies("s", []controller.ZonePolicy{
		allow("allow-v4", "crowdsec-whitelist-cloudflare-External-Dmz-v4", "IPV4", "tml-v4", 200),
		allow("allow-v6", "crowdsec-whitelist-cloudflare-External-Dmz-v6", "IPV6", "tml-v6", 201),
		allow("stale", "crowdsec-whitelist-cloudflare-External-Old-v4", "IPV4", "tml-v4", 202),
		{ID: "block", Name: "crowdsec-policy-External-Dmz-v4-0", Enabled: true, Action: "BLOCK", IPVersion: "IPV4",
			SrcZone: "z-ext", DstZone: "z-dmz", Index: idx(100)},
	})
	pair := ZonePairConfig{SrcName: "External", DstName: "Dmz", SrcZoneID: "z-ext", DstZoneID: "z-dmz"}

	err := mgr.syncSite(ctx, "s", []string{"1.1.1.0/24"}, []string{"2606:4700::/32"}, []ZonePairConfig{pair})
	if err == nil || !strings.Contains(err.Error(), "follows block") {
		t.Fatalf("syncSite err = %v, want the allow-after-block error", err)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "s")
	if err != nil {
		t.Fatalf("ListZonePolicies: %v", err)
	}
	for _, p := range policies {
		if p.ID == "stale" {
			t.Error("stale whitelist policy was not removed")
		}
	}
}

// TestSyncSite_FilteredPolicyDriftIsRecreatedNotUpdated: a PUT would drop the
// port filter, so a drifted filtered ALLOW policy is recreated with it.
func TestSyncSite_FilteredPolicyDriftIsRecreatedNotUpdated(t *testing.T) {
	ctrl := testutil.NewMockController()
	mgr := NewManager(ctrl, []string{"s"}, NewCloudflareProvider("", ""), zerolog.Nop())
	ctx := context.Background()
	ctrl.SetTMLs("s", []controller.TrafficMatchingList{
		{ID: "tml-v4", Name: TMLNameV4, Type: "IPV4_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "1.1.1.0/24"}}},
		{ID: "tml-v6", Name: TMLNameV6, Type: "IPV6_ADDRESSES", Items: []controller.TrafficMatchingListItem{{Type: "SUBNET", Value: "2606:4700::/32"}}},
		{ID: "tml-ports", Name: "crowdsec-whitelist-cloudflare-dstports-External-Dmz", Type: "PORTS", Items: []controller.TrafficMatchingListItem{{Type: "PORT_NUMBER", Value: "443"}}},
	})
	pair := ZonePairConfig{SrcName: "External", DstName: "Dmz", SrcZoneID: "z-ext", DstZoneID: "z-dmz", DstPorts: []int{443}}
	v4, v6 := []string{"1.1.1.0/24"}, []string{"2606:4700::/32"}
	if err := mgr.syncSite(ctx, "s", v4, v6, []ZonePairConfig{pair}); err != nil {
		t.Fatalf("first syncSite: %v", err)
	}
	policies, err := ctrl.ListZonePolicies(ctx, "s")
	if err != nil {
		t.Fatalf("ListZonePolicies: %v", err)
	}
	for i := range policies {
		policies[i].Enabled = false
	}
	ctrl.SetPolicies("s", policies)

	updatesBefore := ctrl.Calls("UpdateZonePolicy")
	if err := mgr.syncSite(ctx, "s", v4, v6, []ZonePairConfig{pair}); err != nil {
		t.Fatalf("second syncSite: %v", err)
	}
	if got := ctrl.Calls("UpdateZonePolicy"); got != updatesBefore {
		t.Errorf("UpdateZonePolicy calls: got %d, want %d (a PUT drops the port filter)", got, updatesBefore)
	}
	policies, err = ctrl.ListZonePolicies(ctx, "s")
	if err != nil {
		t.Fatalf("ListZonePolicies: %v", err)
	}
	if len(policies) != 2 {
		t.Fatalf("policies: got %d, want 2: %+v", len(policies), policies)
	}
	for _, p := range policies {
		if !p.Enabled || p.DstPortTMLID != "tml-ports" {
			t.Errorf("policy %s: enabled %v, DstPortTMLID %q; want enabled with tml-ports", p.Name, p.Enabled, p.DstPortTMLID)
		}
	}
}

func TestCheckWhitelistOrder(t *testing.T) {
	idx := func(i int) *int { return &i }
	tests := []struct {
		name       string
		allowIndex *int
		blockIndex *int
		blockIPVer string
		allowID    string
		wantErr    bool
	}{
		{name: "block precedes allow", allowIndex: idx(200), blockIndex: idx(100), blockIPVer: "IPV4", wantErr: true},
		{name: "allow precedes block", allowIndex: idx(200), blockIndex: idx(300), blockIPVer: "IPV4"},
		{name: "block for both families precedes allow", allowIndex: idx(200), blockIndex: idx(100), blockIPVer: "BOTH", wantErr: true},
		{name: "block for the other family ignored", allowIndex: idx(200), blockIndex: idx(100), blockIPVer: "IPV6"},
		{name: "order not reported: warn, not fail", blockIPVer: "IPV4"},
		{name: "allow policy missing", allowIndex: idx(200), blockIndex: idx(300), blockIPVer: "IPV4", allowID: "gone", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := testutil.NewMockController()
			mgr := NewManager(ctrl, []string{"test-site"}, nil, zerolog.Nop())
			pair := ZonePairConfig{SrcZoneID: "zone-external", DstZoneID: "zone-dmz"}
			ctrl.SetPolicies("test-site", []controller.ZonePolicy{
				{ID: "allow", Name: "cloudflare-allow", Enabled: true, Action: "ALLOW", IPVersion: "IPV4", SrcZone: pair.SrcZoneID, DstZone: pair.DstZoneID, Index: tt.allowIndex},
				{ID: "block", Name: "crowdsec-block", Enabled: true, Action: "BLOCK", IPVersion: tt.blockIPVer, SrcZone: pair.SrcZoneID, DstZone: pair.DstZoneID, Index: tt.blockIndex},
			})
			allowID := "allow"
			if tt.allowID != "" {
				allowID = tt.allowID
			}
			err := mgr.checkWhitelistOrder(context.Background(), "test-site", pair, []string{allowID})
			if (err != nil) != tt.wantErr {
				t.Fatalf("checkWhitelistOrder err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
