package decision

import (
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/rs/zerolog"
)

// FilterConfig holds the parameters for the 8-stage decision pipeline.
type FilterConfig struct {
	// Stage 1: allowed action types
	AllowedActions []string // default: ["ban", "delete"]

	// BanTypes are the decision types applied as bans (BLOCK_DECISION_TYPES).
	// They pass stage 1 alongside AllowedActions.
	BanTypes []string // default: ["ban"]

	// Stage 2: scenario substrings to skip
	BlockScenarioExclude []string

	// Stage 3: allowed origins (empty = all)
	AllowedOrigins []string

	// Stage 4: allowed scopes
	AllowedScopes []string // default: ["ip", "range"]

	// Stage 7: whitelist
	Whitelist []*net.IPNet

	// Stage 8: minimum ban duration (0 = disabled)
	MinBanDuration time.Duration

	// Per-scenario duration overrides: substring -> override duration.
	// When a ban decision's scenario contains the key as a substring,
	// the duration is replaced with the mapped value.
	ScenarioDurationMap map[string]time.Duration
}

// NewFilterConfig returns a FilterConfig with sensible defaults.
func NewFilterConfig() FilterConfig {
	return FilterConfig{
		AllowedActions: []string{"ban", "delete"},
		BanTypes:       []string{"ban"},
		AllowedScopes:  []string{"ip", "range"},
	}
}

// FilterResult holds the decision after pipeline processing.
type FilterResult struct {
	Passed           bool
	Action           string // "ban" or "delete"
	Value            string // sanitized IP or CIDR
	IPv6             bool
	Duration         time.Duration
	DurationOverride bool
	// DecisionDuration is the decision's own remaining duration, whatever
	// override replaced it in Duration. It is zero or negative for a decision
	// that has ended, and zero when the decision carries none.
	DecisionDuration time.Duration
}

// stage labels for metrics
const (
	stageAction    = "1_action"
	stageScenario  = "2_scenario_exclude"
	stageOrigin    = "3_origin"
	stageScope     = "4_scope"
	stageParse     = "5_parse"
	stagePrivate   = "6_private"
	stageWhitelist = "7_whitelist"
	stageMinDur    = "8_min_duration"
)

// Filter runs a new CrowdSec decision through the 8-stage pipeline.
// Returns a FilterResult with Passed=true if the decision should be acted on.
func Filter(d *models.Decision, cfg FilterConfig, log zerolog.Logger) FilterResult {
	return filter(d, cfg, log, false)
}

// FilterDeleted runs a deleted CrowdSec decision through the pipeline. The
// stream reports a deletion with the decision's original type ("ban"), so the
// caller has to say it is a deletion.
func FilterDeleted(d *models.Decision, cfg FilterConfig, log zerolog.Logger) FilterResult {
	return filter(d, cfg, log, true)
}

func filter(d *models.Decision, cfg FilterConfig, log zerolog.Logger, deleted bool) FilterResult {
	if d == nil || d.Type == nil || d.Scope == nil || d.Value == nil {
		metrics.DecisionsFiltered.WithLabelValues(stageParse, "missing_field").Inc()
		log.Warn().Msg("filtered: decision is missing required fields")
		return FilterResult{}
	}
	action := strings.ToLower(*d.Type)
	scope := strings.ToLower(*d.Scope)
	value := *d.Value
	origin := ""
	if d.Origin != nil {
		origin = *d.Origin
	}
	scenario := ""
	if d.Scenario != nil {
		scenario = *d.Scenario
	}

	// Stage 1: action must be an allowed type
	if !containsCI(cfg.AllowedActions, action) && !containsCI(cfg.BanTypes, action) {
		metrics.DecisionsFiltered.WithLabelValues(stageAction, "unsupported_action").Inc()
		log.Trace().Str("action", action).Msg("filtered: unsupported action")
		return FilterResult{}
	}

	// Stages 2, 3, 6 and 7 decide what may be banned. A deletion skips them:
	// it only releases the claim its own decision made, which is a no-op when
	// the ban was never applied, and filtering it would strand a ban applied
	// before BLOCK_SCENARIO_EXCLUDE, CROWDSEC_ORIGINS or BLOCK_WHITELIST changed.
	if deleted {
		action = "delete"
	} else if !containsCI(cfg.BanTypes, action) {
		// A decision in the stream's new list is applied as a ban whatever its
		// type says, so any other type would bypass the ban-only stages.
		metrics.DecisionsFiltered.WithLabelValues(stageAction, "not_a_ban").Inc()
		log.Debug().Str("action", action).Msg("filtered: new decision is not a ban")
		return FilterResult{}
	} else {
		// A new decision of a type listed in BanTypes (captcha, for example)
		// is enforced as a ban: a network firewall can only block.
		action = "ban"
	}
	isBan := action == "ban"

	// Stage 2: scenario exclude
	if exc := excludedBy(scenario, cfg.BlockScenarioExclude); isBan && exc != "" {
		metrics.DecisionsFiltered.WithLabelValues(stageScenario, "excluded_scenario").Inc()
		log.Trace().Str("scenario", scenario).Str("exclude", exc).Msg("filtered: excluded scenario")
		return FilterResult{}
	}

	// Stage 3: origin filter (empty = all allowed)
	if isBan && len(cfg.AllowedOrigins) > 0 && !containsCI(cfg.AllowedOrigins, origin) {
		metrics.DecisionsFiltered.WithLabelValues(stageOrigin, "origin_not_allowed").Inc()
		log.Trace().Str("origin", origin).Msg("filtered: origin not allowed")
		return FilterResult{}
	}

	// Stage 4: scope must be ip or range
	if !containsCI(cfg.AllowedScopes, scope) {
		metrics.DecisionsFiltered.WithLabelValues(stageScope, "unsupported_scope").Inc()
		log.Trace().Str("scope", scope).Msg("filtered: unsupported scope")
		return FilterResult{}
	}

	// Stage 5: parse and sanitize
	sanitized, _, err := ParseAndSanitize(value)
	if err != nil {
		metrics.DecisionsFiltered.WithLabelValues(stageParse, "parse_error").Inc()
		log.Warn().Str("value", value).Err(err).Msg("filtered: parse error")
		return FilterResult{}
	}
	isV6 := IsIPv6(sanitized)
	if TooBroad(sanitized, isV6) {
		metrics.DecisionsFiltered.WithLabelValues(stageParse, "range_too_broad").Inc()
		log.Warn().Str("value", sanitized).Msg("filtered: range is broader than /8 (IPv4) or /32 (IPv6)")
		return FilterResult{}
	}

	// Stage 6: reject private/loopback/link-local/ULA
	if isBan && IsPrivate(sanitized) {
		metrics.DecisionsFiltered.WithLabelValues(stagePrivate, "private_ip").Inc()
		log.Trace().Str("ip", sanitized).Msg("filtered: private/loopback/link-local IP")
		return FilterResult{}
	}

	// Stage 7: reject whitelisted IPs/CIDRs
	if isBan && IsWhitelisted(sanitized, cfg.Whitelist) {
		metrics.DecisionsFiltered.WithLabelValues(stageWhitelist, "whitelisted").Inc()
		log.Trace().Str("ip", sanitized).Msg("filtered: whitelisted IP")
		return FilterResult{}
	}

	// Stage 8: minimum ban duration
	var dur time.Duration
	if d.Duration != nil && *d.Duration != "" {
		parsed, parseErr := time.ParseDuration(*d.Duration)
		if parseErr == nil {
			dur = parsed
			// A ban that has already run out would otherwise be stored with an
			// expiry in the past, or with none at all for a zero duration.
			if isBan && parsed <= 0 {
				metrics.DecisionsFiltered.WithLabelValues(stageMinDur, "non_positive_duration").Inc()
				log.Debug().Str("ip", sanitized).Str("duration", *d.Duration).Msg("filtered: ban duration is not positive")
				return FilterResult{}
			}
		}
	}
	if isBan && cfg.MinBanDuration > 0 && dur > 0 && dur < cfg.MinBanDuration {
		metrics.DecisionsFiltered.WithLabelValues(stageMinDur, "too_short").Inc()
		log.Trace().Str("ip", sanitized).Stringer("duration", dur).Stringer("min", cfg.MinBanDuration).Msg("filtered: ban duration too short")
		return FilterResult{}
	}

	ownDuration := dur

	// Per-scenario duration override: if the scenario contains any configured key
	// as a substring, replace the duration with the mapped value.
	matchedKey := ""
	if isBan {
		for key, overrideDur := range cfg.ScenarioDurationMap {
			if key != "" && strings.Contains(scenario, key) && longerOrFirst(key, matchedKey) {
				dur = overrideDur
				matchedKey = key
			}
		}
	}

	return FilterResult{
		Passed:           true,
		Action:           action,
		Value:            sanitized,
		IPv6:             isV6,
		Duration:         dur,
		DurationOverride: matchedKey != "",
		DecisionDuration: ownDuration,
	}
}

// Unbannable reports whether a sanitized address or range must never be
// banned: broader than /8 or /32, private, or covered by the whitelist. These
// are Filter's stage 5 range guard and stages 6 and 7 in one check.
func Unbannable(value string, ipv6 bool, whitelist []*net.IPNet) bool {
	return TooBroad(value, ipv6) || IsPrivate(value) || IsWhitelisted(value, whitelist)
}

// excludedBy returns the first non-empty entry of excludes that scenario
// contains, or "" when none does.
func excludedBy(scenario string, excludes []string) string {
	for _, exc := range excludes {
		if exc != "" && strings.Contains(scenario, exc) {
			return exc
		}
	}
	return ""
}

// Ranges broader than these prefixes are never banned: a range that large is
// almost certainly a mistake or a hostile feed, and would cut off a large
// share of the internet. Smaller private ranges are caught by stage 6.
const (
	DefaultMinRangePrefixV4 = 8
	DefaultMinRangePrefixV6 = 32
)

// DefaultMaxFeedCoverage is the largest share of the IPv4 address space, in
// percent, one blocklist feed may cover. Lists of attackers cover well under
// 1%, while a feed that lists most /8 ranges, each of which is narrow enough
// on its own, would cut off the internet. IPv6 needs no such limit: as many /32
// ranges as a feed may hold are below 0.1% of the global unicast space.
const DefaultMaxFeedCoverage = 25

// TooBroad reports whether value is a range broader than /8 (IPv4) or /32
// (IPv6). A single address is never too broad.
func TooBroad(value string, ipv6 bool) bool {
	return TooBroadFor(value, ipv6, DefaultMinRangePrefixV4, DefaultMinRangePrefixV6)
}

// TooBroadFor is TooBroad with the shortest accepted prefix length chosen by
// the caller for each address family.
func TooBroadFor(value string, ipv6 bool, minV4, minV6 int) bool {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return false // a single address
	}
	if ipv6 {
		return prefix.Bits() < minV6
	}
	return prefix.Bits() < minV4
}

// longerOrFirst reports whether key should replace matched as the scenario
// duration override: the longest key wins, and equal lengths resolve by
// lexical order so the result does not depend on map iteration order.
func longerOrFirst(key, matched string) bool {
	if len(key) != len(matched) {
		return len(key) > len(matched)
	}
	return key < matched
}

func containsCI(haystack []string, needle string) bool {
	for _, h := range haystack {
		if strings.EqualFold(h, needle) {
			return true
		}
	}
	return false
}
