package testutil

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
)

// MockController implements controller.Controller for testing.
// All methods are safe for concurrent use.
type MockController struct {
	mu sync.Mutex

	// Preset list responses per site
	groups   map[string][]controller.FirewallGroup
	rules    map[string][]controller.FirewallRule
	policies map[string][]controller.ZonePolicy
	zones    map[string][]controller.Zone
	tmls     map[string][]controller.TrafficMatchingList

	// orderPolicies assigns creation-order indices to new zone policies.
	orderPolicies bool

	// refuseReferencedLists makes DeleteTrafficMatchingList fail for a list a
	// zone policy still references, as UniFi does.
	refuseReferencedLists bool

	// Preset site ID mappings: internalReference -> UUID
	siteIDs map[string]string

	// discoveredSites preset for DiscoverSites
	discoveredSites []string

	// Preset feature detection results per site
	features map[string]map[string]bool

	// version is what ApplicationVersion reports.
	version string

	// Error injection: method -> next error (consumed on first call)
	errors map[string]error

	// Call counts per method
	calls map[string]int

	// Auto-increment ID counter for created resources
	nextID int

	// refusedMembers are group members UpdateFirewallGroup rejects the way
	// the classic API does (HTTP 400 FirewallGroupInvalidArgs naming it).
	refusedMembers map[string]bool
}

// RefuseGroupMember makes UpdateFirewallGroup fail with an ErrBadRequest
// naming member whenever a write includes it.
func (m *MockController) RefuseGroupMember(member string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusedMembers == nil {
		m.refusedMembers = make(map[string]bool)
	}
	m.refusedMembers[member] = true
}

// AcceptGroupMember undoes RefuseGroupMember for member.
func (m *MockController) AcceptGroupMember(member string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.refusedMembers, member)
}

// NewMockController returns a zero-state MockController ready for use.
func NewMockController() *MockController {
	return &MockController{
		groups:   make(map[string][]controller.FirewallGroup),
		rules:    make(map[string][]controller.FirewallRule),
		policies: make(map[string][]controller.ZonePolicy),
		zones:    make(map[string][]controller.Zone),
		tmls:     make(map[string][]controller.TrafficMatchingList),
		siteIDs:  make(map[string]string),
		features: make(map[string]map[string]bool),
		errors:   make(map[string]error),
		calls:    make(map[string]int),
		version:  "10.6.106",
	}
}

// SetSiteID presets the UUID returned for a site internalReference.
func (m *MockController) SetSiteID(name, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.siteIDs[name] = id
}

// SetTMLs presets the list of traffic matching lists returned for a site.
func (m *MockController) SetTMLs(site string, tmls []controller.TrafficMatchingList) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tmls[site] = tmls
}

// SetGroups presets the list of firewall groups returned for a site.
func (m *MockController) SetGroups(site string, groups []controller.FirewallGroup) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groups[site] = groups
}

// SetRules presets the list of firewall rules returned for a site.
func (m *MockController) SetRules(site string, rules []controller.FirewallRule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rules[site] = rules
}

// SetPolicies presets the list of zone policies returned for a site.
func (m *MockController) SetPolicies(site string, policies []controller.ZonePolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies[site] = policies
}

// SetZones presets the list of zones returned for a site.
func (m *MockController) SetZones(site string, zones []controller.Zone) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.zones[site] = zones
}

// SetHasFeature presets the feature detection result for a site/feature pair.
func (m *MockController) SetHasFeature(site, feature string, val bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.features[site] == nil {
		m.features[site] = make(map[string]bool)
	}
	m.features[site][feature] = val
}

// SetVersion presets the UniFi Network version ApplicationVersion reports.
func (m *MockController) SetVersion(version string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.version = version
}

// SetError injects an error to be returned on the next call to the named method.
// The error is consumed (returned once) and then cleared.
func (m *MockController) SetError(method string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errors[method] = err
}

// Calls returns the total number of times the named method was called.
func (m *MockController) Calls(method string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls[method]
}

// ResetCalls clears every call count, so a test can count the calls of one
// operation after setting up for it.
func (m *MockController) ResetCalls() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.calls)
}

// popError returns and clears any pending error for the given method.
func (m *MockController) popError(method string) error {
	err := m.errors[method]
	delete(m.errors, method)
	return err
}

// track increments the call counter for name and returns any pending injected
// error. Must be called with m.mu held.
func (m *MockController) track(name string) error {
	m.calls[name]++
	return m.popError(name)
}

func (m *MockController) newID() string {
	m.nextID++
	return fmt.Sprintf("mock-id-%d", m.nextID)
}

// --- Controller interface implementation ------------------------------------

func (m *MockController) ListFirewallGroups(ctx context.Context, site string) ([]controller.FirewallGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("ListFirewallGroups"); err != nil {
		return nil, err
	}
	return append([]controller.FirewallGroup{}, m.groups[site]...), nil
}

func (m *MockController) CreateFirewallGroup(ctx context.Context, site string, g controller.FirewallGroup) (controller.FirewallGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("CreateFirewallGroup"); err != nil {
		return controller.FirewallGroup{}, err
	}
	g.ID = m.newID()
	m.groups[site] = append(m.groups[site], g)
	return g, nil
}

func (m *MockController) UpdateFirewallGroup(ctx context.Context, site string, g controller.FirewallGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("UpdateFirewallGroup"); err != nil {
		return err
	}
	for _, member := range g.GroupMembers {
		if m.refusedMembers[member] {
			return &controller.ErrBadRequest{
				Body: fmt.Sprintf(`{"meta":{"rc":"error","args":%q,"msg":"api.err.FirewallGroupInvalidArgs"},"data":[]}`, member),
				Arg:  member,
			}
		}
	}
	for i, existing := range m.groups[site] {
		if existing.ID == g.ID {
			m.groups[site][i] = g
			return nil
		}
	}
	return nil
}

func (m *MockController) DeleteFirewallGroup(ctx context.Context, site string, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("DeleteFirewallGroup"); err != nil {
		return err
	}
	groups := m.groups[site][:0]
	for _, g := range m.groups[site] {
		if g.ID != id {
			groups = append(groups, g)
		}
	}
	m.groups[site] = groups
	return nil
}

func (m *MockController) ListFirewallRules(ctx context.Context, site string) ([]controller.FirewallRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("ListFirewallRules"); err != nil {
		return nil, err
	}
	return append([]controller.FirewallRule{}, m.rules[site]...), nil
}

// ruleIndexConflict returns the classic API's refusal when another rule of
// r's ruleset holds r's index. Must be called with m.mu held.
func (m *MockController) ruleIndexConflict(site string, r controller.FirewallRule) error {
	for _, existing := range m.rules[site] {
		if existing.ID != r.ID && existing.Ruleset == r.Ruleset && existing.RuleIndex == r.RuleIndex {
			return &controller.ErrConflict{Msg: "api.err.FirewallRuleIndexExisted"}
		}
	}
	return nil
}

func (m *MockController) CreateFirewallRule(ctx context.Context, site string, r controller.FirewallRule) (controller.FirewallRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("CreateFirewallRule"); err != nil {
		return controller.FirewallRule{}, err
	}
	if err := m.ruleIndexConflict(site, r); err != nil {
		return controller.FirewallRule{}, err
	}
	r.ID = m.newID()
	m.rules[site] = append(m.rules[site], r)
	return r, nil
}

func (m *MockController) UpdateFirewallRule(ctx context.Context, site string, r controller.FirewallRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("UpdateFirewallRule"); err != nil {
		return err
	}
	if err := m.ruleIndexConflict(site, r); err != nil {
		return err
	}
	for i, existing := range m.rules[site] {
		if existing.ID == r.ID {
			m.rules[site][i] = r
			return nil
		}
	}
	return nil
}

func (m *MockController) DeleteFirewallRule(ctx context.Context, site string, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("DeleteFirewallRule"); err != nil {
		return err
	}
	rules := m.rules[site][:0]
	for _, r := range m.rules[site] {
		if r.ID != id {
			rules = append(rules, r)
		}
	}
	m.rules[site] = rules
	return nil
}

func (m *MockController) ListZonePolicies(ctx context.Context, site string) ([]controller.ZonePolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("ListZonePolicies"); err != nil {
		return nil, err
	}
	return append([]controller.ZonePolicy{}, m.policies[site]...), nil
}

func (m *MockController) CreateZonePolicy(ctx context.Context, site string, p controller.ZonePolicy) (controller.ZonePolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("CreateZonePolicy"); err != nil {
		return controller.ZonePolicy{}, err
	}
	p.ID = m.newID()
	if m.orderPolicies {
		next := 0
		for _, existing := range m.policies[site] {
			if existing.Index != nil && *existing.Index >= next {
				next = *existing.Index + 1
			}
		}
		p.Index = &next
	}
	m.policies[site] = append(m.policies[site], p)
	return p, nil
}

// OrderPoliciesOnCreate makes CreateZonePolicy give each new policy an index
// after every existing one, as the controller orders integration-created
// policies by creation.
func (m *MockController) OrderPoliciesOnCreate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.orderPolicies = true
}

func (m *MockController) UpdateZonePolicy(ctx context.Context, site string, p controller.ZonePolicy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("UpdateZonePolicy"); err != nil {
		return err
	}
	for i, existing := range m.policies[site] {
		if existing.ID == p.ID {
			m.policies[site][i] = p
			return nil
		}
	}
	return nil
}

func (m *MockController) DeleteZonePolicy(ctx context.Context, site string, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("DeleteZonePolicy"); err != nil {
		return err
	}
	policies := m.policies[site][:0]
	for _, p := range m.policies[site] {
		if p.ID != id {
			policies = append(policies, p)
		}
	}
	m.policies[site] = policies
	return nil
}

func (m *MockController) GetZoneID(ctx context.Context, siteID, zoneName string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("GetZoneID"); err != nil {
		return "", err
	}

	zones := m.zones[siteID]
	for _, z := range zones {
		if z.Name == zoneName || z.ID == zoneName {
			return z.ID, nil
		}
	}
	if len(zones) > 0 {
		return "", fmt.Errorf("zone %q not found at site %q", zoneName, siteID)
	}
	// A site without preset zones resolves any name to itself, for tests
	// that pass zone IDs directly.
	return zoneName, nil
}

func (m *MockController) HasFeature(ctx context.Context, site string, feature string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("HasFeature"); err != nil {
		return false, err
	}
	if siteFeatures, ok := m.features[site]; ok {
		if val, ok := siteFeatures[feature]; ok {
			return val, nil
		}
	}
	return false, nil
}

func (m *MockController) ApplicationVersion(ctx context.Context, site string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("ApplicationVersion"); err != nil {
		return "", err
	}
	return m.version, nil
}

func (m *MockController) InvalidateZoneCache(site string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls["InvalidateZoneCache"]++
}

func (m *MockController) Ping(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.track("Ping")
}

func (m *MockController) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls["Close"]++
	return nil
}

func (m *MockController) GetSiteID(ctx context.Context, siteName string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("GetSiteID"); err != nil {
		return "", err
	}
	if id, ok := m.siteIDs[siteName]; ok {
		return id, nil
	}
	// Passthrough: return siteName as its own ID (useful for tests that use UUID-like names directly).
	return siteName, nil
}

func (m *MockController) DiscoverZones(ctx context.Context, site string) ([]controller.Zone, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("DiscoverZones"); err != nil {
		return nil, err
	}
	return append([]controller.Zone{}, m.zones[site]...), nil
}

func (m *MockController) ListTrafficMatchingLists(ctx context.Context, site string) ([]controller.TrafficMatchingList, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("ListTrafficMatchingLists"); err != nil {
		return nil, err
	}
	return append([]controller.TrafficMatchingList{}, m.tmls[site]...), nil
}

func (m *MockController) CreateTrafficMatchingList(ctx context.Context, site string, list controller.TrafficMatchingList) (controller.TrafficMatchingList, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("CreateTrafficMatchingList"); err != nil {
		return controller.TrafficMatchingList{}, err
	}
	list.ID = m.newID()
	m.tmls[site] = append(m.tmls[site], list)
	return list, nil
}

func (m *MockController) UpdateTrafficMatchingList(ctx context.Context, site string, list controller.TrafficMatchingList) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("UpdateTrafficMatchingList"); err != nil {
		return err
	}
	for i, existing := range m.tmls[site] {
		if existing.ID == list.ID {
			m.tmls[site][i] = list
			return nil
		}
	}
	return nil
}

// SetDiscoveredSites presets the sites returned by DiscoverSites.
func (m *MockController) SetDiscoveredSites(sites []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.discoveredSites = append([]string{}, sites...)
}

func (m *MockController) DiscoverSites(ctx context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("DiscoverSites"); err != nil {
		return nil, err
	}
	return append([]string{}, m.discoveredSites...), nil
}

// RefuseReferencedListDeletes makes DeleteTrafficMatchingList refuse a list
// that a zone policy still references, as UniFi does.
func (m *MockController) RefuseReferencedListDeletes() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refuseReferencedLists = true
}

func (m *MockController) DeleteTrafficMatchingList(ctx context.Context, site string, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.track("DeleteTrafficMatchingList"); err != nil {
		return err
	}
	if m.refuseReferencedLists {
		for _, p := range m.policies[site] {
			if slices.Contains(p.TrafficMatchingListIDs, id) {
				return &controller.ErrBadRequest{Body: `{"code":"api.firewall.traffic-matching-list.in-use","message":"list is referenced by policy ` + p.Name + `"}`}
			}
		}
	}
	tmls := m.tmls[site][:0]
	for _, t := range m.tmls[site] {
		if t.ID != id {
			tmls = append(tmls, t)
		}
	}
	m.tmls[site] = tmls
	return nil
}
