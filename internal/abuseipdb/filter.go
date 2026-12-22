package abuseipdb

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Origins the LAPI gives to the decisions of this CrowdSec installation. Bans
// from the community blocklist and from lists are other people's detections
// and are never reported.
const (
	originDetection = "crowdsec"
	originManual    = "cscli"
)

// Reasons a decision or a queued report is skipped, the label values of the
// skipped_total metric.
const (
	skipType        = "type"
	skipScope       = "scope"
	skipAddress     = "invalid_address"
	skipPrivate     = "private_address"
	skipWhitelisted = "whitelisted"
	skipProtected   = "protected"
	skipScenario    = "scenario_excluded"
	skipDuration    = "min_duration"
	skipManual      = "manual_disabled"
	skipCooldown    = "cooldown"
	skipQueued      = "already_queued"
	skipQueueFull   = "queue_full"
	skipBufferFull  = "buffer_full"
	skipExpired     = "expired"
	skipCorrupt     = "corrupt"
	skipStateError  = "state_error"
)

// durationSlack is how far a decision may be short of the minimum duration.
// The LAPI sends the time a decision has left, which is always a little less
// than its original length.
const durationSlack = time.Minute

// alwaysExcluded lists the scenarios that are never reported. AbuseIPDB's
// reporting policy forbids reports whose source address can be spoofed (UDP,
// SYN floods, TCP without a completed handshake), which rules out port scans
// read from firewall logs, and an impossible travel alert is about a user's
// sign-ins rather than an attack from the address.
var alwaysExcluded = []string{"scan-multi_ports", "udp-flood", "impossible-travel", "impossible_travel"}

// privateRanges are the private and reserved ranges that are never reported.
// The documentation ranges (RFC 5737, RFC 3849) are deliberately not listed:
// they never appear in real traffic, and tests use them as public addresses.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local (RFC 3927)
	netip.MustParsePrefix("0.0.0.0/8"),      // this network
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking (RFC 2544)
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved and limited broadcast
	netip.MustParsePrefix("::/128"),         // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("fc00::/7"),       // IPv6 unique local (RFC 4193)
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

// Decision is a CrowdSec LAPI decision.
type Decision struct {
	ID       int64
	UUID     string
	Origin   string
	Scenario string
	Scope    string
	Type     string
	Value    string
	Duration string
}

// candidate is a decision that passed the filters.
type candidate struct {
	key      string // identifies the decision across polls and restarts
	addr     netip.Addr
	scenario string // as it may appear in a public report
	manual   bool
	endsAt   time.Time
}

// decisionKey identifies a decision by its UUID when the LAPI sends one, else
// by its database ID together with the address, because a recreated LAPI
// database starts counting IDs from 1 again.
func decisionKey(d *Decision, addr netip.Addr) string {
	if d.UUID != "" {
		return "uuid:" + d.UUID
	}
	return fmt.Sprintf("id:%d:%s", d.ID, addr)
}

// filter decides which decisions may be reported. It holds no state, so any
// goroutine may use it.
type filter struct {
	manual      bool
	whitelist   []netip.Prefix
	protected   func(netip.Addr) bool
	minDuration time.Duration
	exclude     []string
}

func newFilter(cfg Config) *filter {
	f := &filter{
		manual:      cfg.ReportManual,
		protected:   cfg.Protected,
		minDuration: cfg.MinDuration,
		exclude:     slices.Clone(alwaysExcluded),
	}
	for _, prefix := range cfg.Whitelist {
		f.whitelist = append(f.whitelist, unmapPrefix(prefix))
	}
	for _, pattern := range cfg.ScenarioExclude {
		// An empty pattern is contained in every scenario.
		if pattern = strings.ToLower(strings.TrimSpace(pattern)); pattern != "" {
			f.exclude = append(f.exclude, pattern)
		}
	}
	return f
}

// local reports whether the decision was made by this CrowdSec installation
// and is of an origin that is reported. Almost every decision of a large
// snapshot fails this check, so it comes before any other.
func (f *filter) local(d *Decision) bool {
	return d.Origin == originDetection || (f.manual && d.Origin == originManual)
}

// admit applies every filter but local to a decision received at the given
// time. It returns the reason the decision is skipped, or "" when it may be
// reported.
func (f *filter) admit(d *Decision, at time.Time) (candidate, string) {
	if !strings.EqualFold(d.Type, "ban") {
		return candidate{}, skipType
	}
	if !strings.EqualFold(d.Scope, "ip") {
		return candidate{}, skipScope
	}
	addr, err := parseAddr(d.Value)
	if err != nil {
		return candidate{}, skipAddress
	}
	// A duration that does not parse counts as none.
	duration, _ := time.ParseDuration(d.Duration)
	if f.minDuration > 0 && duration < f.minDuration-durationSlack {
		return candidate{}, skipDuration
	}
	// The generated reason of a manual decision is checked as well as the text
	// that replaces it.
	if f.scenarioExcluded(d.Scenario) {
		return candidate{}, skipScenario
	}
	c := candidate{
		key:      decisionKey(d, addr),
		addr:     addr,
		scenario: publicScenario(d.Origin, d.Scenario),
		manual:   d.Origin == originManual,
		endsAt:   at.Add(duration),
	}
	return c, f.recheck(c.addr, c.scenario, c.manual)
}

// recheck applies the filters that hold for an address and scenario at any
// time. A queued report passes them again right before it is sent, because the
// configuration may have changed since and a report is public.
func (f *filter) recheck(addr netip.Addr, scenario string, manual bool) string {
	contains := func(prefix netip.Prefix) bool { return prefix.Contains(addr) }
	switch {
	case manual && !f.manual:
		return skipManual
	case slices.ContainsFunc(privateRanges, contains):
		return skipPrivate
	case slices.ContainsFunc(f.whitelist, contains):
		return skipWhitelisted
	case f.scenarioExcluded(scenario):
		return skipScenario
	case f.protected != nil && f.protected(addr):
		return skipProtected
	}
	return ""
}

func (f *filter) scenarioExcluded(scenario string) bool {
	scenario = strings.ToLower(scenario)
	return slices.ContainsFunc(f.exclude, func(pattern string) bool { return strings.Contains(scenario, pattern) })
}

// parseAddr parses a decision value as one IP address and unmaps IPv4-mapped
// IPv6 addresses. A single-host prefix (/32 for IPv4, /128 for IPv6) is
// accepted as its address. Wider prefixes and zoned addresses are rejected: an
// IP-scoped decision names exactly one host, and that is what gets reported.
func parseAddr(value string) (netip.Addr, error) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("value %q is not an IP address: %w", value, err)
		}
		if !prefix.IsSingleIP() {
			return netip.Addr{}, fmt.Errorf("value %q is a network, not a single IP address", value)
		}
		return prefix.Addr().Unmap(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("value %q is not an IP address: %w", value, err)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("value %q has a zone", value)
	}
	return addr.Unmap(), nil
}

// unmapPrefix returns a prefix of IPv4-mapped addresses as the IPv4 prefix it
// stands for, and any other prefix unchanged.
func unmapPrefix(prefix netip.Prefix) netip.Prefix {
	const mappedBits = 96
	if prefix.Addr().Is4In6() && prefix.Bits() >= mappedBits {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-mappedBits)
	}
	return prefix
}
