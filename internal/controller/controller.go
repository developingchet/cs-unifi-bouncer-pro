package controller

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// FirewallGroup represents a UniFi address-list group.
type FirewallGroup struct {
	ID           string
	Name         string
	GroupType    string // "address-group" or "ipv6-address-group"
	GroupMembers []string
}

// FirewallRule represents a UniFi firewall rule (legacy mode).
type FirewallRule struct {
	ID                  string
	Name                string
	Enabled             bool
	RuleIndex           int
	Action              string // "drop" or "reject"
	Ruleset             string // "WAN_IN", "WANv6_IN", etc.
	Description         string
	Logging             bool
	Protocol            string
	SrcFirewallGroupIDs []string
}

// ZonePolicy represents a UniFi zone-based firewall policy.
type ZonePolicy struct {
	ID                     string
	Name                   string
	Index                  *int // controller order within a zone pair, when reported
	Enabled                bool
	Action                 string // "BLOCK", "ALLOW", "REJECT"
	AllowReturnTraffic     bool   // only valid for ALLOW action
	Description            string
	SrcZone                string
	DstZone                string
	IPVersion              string   // "IPV4", "IPV6", "BOTH"
	TrafficMatchingListIDs []string // proxy API: source.ip_group_id (single ID)
	ConnectionStateFilter  []string // e.g. ["NEW", "INVALID"]
	LoggingEnabled         bool
	// ReportFlowEnabled is whether matches show in Insights Flows (UniFi
	// Network 11 and later; nil when the controller does not report it). The
	// bouncer does not manage it: writes carry the value the policy already
	// has, so a setting made in the UniFi UI survives repairs.
	ReportFlowEnabled *bool
	SrcPortTMLID      string // TML of type "PORTS" for source port filter (empty = any)
	DstPortTMLID      string // TML of type "PORTS" for destination port filter (empty = any)
	DstIPTMLID        string // TML of type IPV4_ADDRESSES or IPV6_ADDRESSES for dst IP filter (empty = any)
}

// Zone represents a UniFi network zone (topology discovery).
type Zone struct {
	ID         string
	Name       string
	NetworkIDs []string
	Origin     string // metadata.origin from integration v1 API, e.g. "USER_DEFINED"
}

// TrafficMatchingList represents an integration v1 IP/port list (zone mode).
type TrafficMatchingList struct {
	ID    string
	Type  string // "IPV4_ADDRESSES", "IPV6_ADDRESSES", "PORTS"
	Name  string
	Items []TrafficMatchingListItem
}

// TrafficMatchingListItem is one entry in a TrafficMatchingList.
type TrafficMatchingListItem struct {
	Type  string `json:"-"` // "IP_ADDRESS", "SUBNET", "PORT_NUMBER"; omitted from JSON to match wire format
	Value string
}

// Controller is the UniFi API seam. All methods accept context for deadline control.
type Controller interface {
	// Firewall Groups (address lists) — legacy mode only
	ListFirewallGroups(ctx context.Context, site string) ([]FirewallGroup, error)
	CreateFirewallGroup(ctx context.Context, site string, g FirewallGroup) (FirewallGroup, error)
	UpdateFirewallGroup(ctx context.Context, site string, g FirewallGroup) error
	DeleteFirewallGroup(ctx context.Context, site string, id string) error

	// Legacy Rules (WAN_IN / WANv6_IN) — legacy mode only
	ListFirewallRules(ctx context.Context, site string) ([]FirewallRule, error)
	CreateFirewallRule(ctx context.Context, site string, r FirewallRule) (FirewallRule, error)
	UpdateFirewallRule(ctx context.Context, site string, r FirewallRule) error
	DeleteFirewallRule(ctx context.Context, site string, id string) error

	// Zone-Based Policies — integration v1
	ListZonePolicies(ctx context.Context, site string) ([]ZonePolicy, error)
	CreateZonePolicy(ctx context.Context, site string, p ZonePolicy) (ZonePolicy, error)
	UpdateZonePolicy(ctx context.Context, site string, p ZonePolicy) error
	DeleteZonePolicy(ctx context.Context, site string, id string) error

	// Traffic Matching Lists — integration v1, zone mode only
	ListTrafficMatchingLists(ctx context.Context, site string) ([]TrafficMatchingList, error)
	CreateTrafficMatchingList(ctx context.Context, site string, list TrafficMatchingList) (TrafficMatchingList, error)
	UpdateTrafficMatchingList(ctx context.Context, site string, list TrafficMatchingList) error
	DeleteTrafficMatchingList(ctx context.Context, site string, id string) error

	// Site and Zone Resolution — integration v1
	GetSiteID(ctx context.Context, siteName string) (string, error)
	GetZoneID(ctx context.Context, site, zoneName string) (string, error)
	DiscoverZones(ctx context.Context, site string) ([]Zone, error)
	DiscoverSites(ctx context.Context) ([]string, error)

	// InvalidateZoneCache evicts all cached zone IDs, site IDs, and feature flags
	// for the given site. Call before re-resolving zone names to ensure fresh data.
	InvalidateZoneCache(site string)

	// Feature Detection
	HasFeature(ctx context.Context, site string, feature string) (bool, error)

	// ApplicationVersion reports the UniFi Network application version, such
	// as "10.6.106". site is used only by session logins, which read it from
	// that site's sysinfo.
	ApplicationVersion(ctx context.Context, site string) (string, error)

	// Session
	Ping(ctx context.Context) error
	Close() error
}

// --- Typed errors -----------------------------------------------------------

// ErrUnauthorized is returned on HTTP 401 responses.
type ErrUnauthorized struct {
	Msg string
}

func (e *ErrUnauthorized) Error() string {
	return fmt.Sprintf("unauthorized: %s", e.Msg)
}

// ErrNotFound is returned when a resource does not exist.
type ErrNotFound struct {
	URL string
}

func (e *ErrNotFound) Error() string {
	if e.URL != "" {
		return "not found: " + e.URL
	}
	return "not found"
}

// ErrRateLimit is returned when the controller signals rate limiting.
type ErrRateLimit struct {
	RetryAfter time.Duration
}

func (e *ErrRateLimit) Error() string {
	return fmt.Sprintf("rate limited (retry after %s)", e.RetryAfter)
}

// ErrBadRequest is an HTTP 400 the controller returned for a request it
// understood but refused, such as a firewall group member it does not accept.
// The controller is healthy; retrying the same request fails the same way.
type ErrBadRequest struct {
	Body string
	// Arg is the offending value the classic API names in meta.args (for
	// api.err.FirewallGroupInvalidArgs, the rejected group member), or "".
	Arg string
}

func (e *ErrBadRequest) Error() string {
	return fmt.Sprintf("bad request: %s", e.Body)
}

// ErrHTTPStatus is any other response outside 2xx, such as the 502 or 503 of a
// console whose Network application is restarting.
type ErrHTTPStatus struct {
	Code int
	Body string
}

func (e *ErrHTTPStatus) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("UniFi API returned HTTP %d", e.Code)
	}
	return fmt.Sprintf("UniFi API returned HTTP %d: %s", e.Code, e.Body)
}

// classicMsgIDInvalid is the classic API's message for an object ID it does
// not hold.
const classicMsgIDInvalid = "api.err.IdInvalid"

// classicIDInvalid reports whether err is the classic API's 400 for an object
// ID it does not hold.
func classicIDInvalid(err error) bool {
	var bad *ErrBadRequest
	if !errors.As(err, &bad) {
		return false
	}
	return classicErrorMsg([]byte(bad.Body)) == classicMsgIDInvalid
}

// ErrConflict is returned when a create operation would cause a duplicate.
type ErrConflict struct {
	Msg string
}

func (e *ErrConflict) Error() string {
	return fmt.Sprintf("conflict: %s", e.Msg)
}

// confirmDeleted keeps DELETE idempotent without trusting a bare 404. A 404
// means the object is gone, but it is also what a wrong site, a stale site
// UUID or a mistyped path returns, and treating that as success would make
// the caller forget an object that still exists. So when delErr wraps
// *ErrNotFound, the collection is listed through stillListed and the delete
// counts as done only if the listing succeeds and the object is not in it.
// The classic API answers a delete of an ID it no longer holds with a 400
// api.err.IdInvalid instead of a 404, and is confirmed the same way.
// Every other delErr, including nil, is returned as it is, so a delete that
// succeeds costs no extra request. The errors returned for an unconfirmed
// 404 deliberately do not wrap *ErrNotFound: callers read that type as
// "already gone".
func confirmDeleted(delErr error, what string, stillListed func() (bool, error)) error {
	var nf *ErrNotFound
	if !errors.As(delErr, &nf) && !classicIDInvalid(delErr) {
		return delErr
	}
	listed, err := stillListed()
	if err != nil {
		var collectionMissing *ErrNotFound
		if errors.As(err, &collectionMissing) {
			return fmt.Errorf("delete %s returned not found and so did its collection (%s); the site or path may be wrong", what, collectionMissing.URL)
		}
		return fmt.Errorf("delete %s returned not found and the collection could not be listed to confirm it is gone: %w", what, err)
	}
	if listed {
		return fmt.Errorf("delete %s returned not found but the object is still listed", what)
	}
	return nil
}
