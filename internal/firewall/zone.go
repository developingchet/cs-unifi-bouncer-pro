package firewall

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/rs/zerolog"
)

// ZoneConfig holds configuration for zone-based firewall mode.
type ZoneConfig struct {
	IPv6Disabled bool
	// ZonePairs holds the inbound pairs followed by the egress pairs
	// (ZonePair.Egress) of every site; sitePairs picks a site's own.
	ZonePairs              []config.ZonePair
	Description            string
	LogDrops               bool
	ConnectionStates       []string
	EgressConnectionStates []string
	APIWriteDelay          time.Duration
}

// errNoZonePairs is returned instead of acting on an empty zone pair set:
// every block policy the bouncer manages would look like it belongs to a
// removed pair, and the orphan sweep would delete all of them.
var errNoZonePairs = errors.New("no zone pairs configured; refusing to manage zone policies, which would delete every block policy")

// ZoneManager manages zone-based firewall policies.
type ZoneManager struct {
	preview bool // Only the private planner instance may simulate missing filters.
	cfg     ZoneConfig
	namer   *Namer
	ctrl    controller.Controller
	store   storage.Store
	log     zerolog.Logger
	opMu    sync.Mutex // serialize config reload with policy operations

	mu           sync.RWMutex
	zoneCache    map[string]map[string]string     // site -> zone name -> zone ID
	portTMLCache map[string]map[string]portTMLIDs // site -> filterKey(pair) -> port TML IDs
	// egressOrderReported holds, per site, the ALLOW policies last reported
	// as evaluated before an egress block.
	egressOrderReported map[string]string
}

// NewZoneManager constructs a ZoneManager.
func NewZoneManager(cfg ZoneConfig, namer *Namer, ctrl controller.Controller, store storage.Store, log zerolog.Logger) *ZoneManager {
	return &ZoneManager{cfg: cfg, namer: namer, ctrl: controller.WithListingPasses(ctrl), store: store, log: log}
}

// sitePairs returns the zone pairs that apply to site.
func (zm *ZoneManager) sitePairs(site string) []config.ZonePair {
	zm.mu.RLock()
	defer zm.mu.RUnlock()
	return config.PairsForSite(zm.cfg.ZonePairs, site)
}

// Bootstrap performs fail-fast startup discovery for all configured sites:
//  1. Resolves each site name to its integration v1 UUID (fails if missing).
//  2. Fetches all firewall zones for each site (fails if unavailable).
//  3. At DEBUG log level, emits a structured log for each discovered zone.
func (zm *ZoneManager) Bootstrap(ctx context.Context, sites []string) error {
	zm.opMu.Lock()
	defer zm.opMu.Unlock()
	for _, site := range sites {
		pairs := zm.sitePairs(site)
		if err := zm.validateNames(site, pairs); err != nil {
			return err
		}
		siteID, err := zm.ctrl.GetSiteID(ctx, site)
		if err != nil {
			return fmt.Errorf("resolve site UUID for %q: %w", site, err)
		}
		zm.log.Info().Str("site", site).Str("site_id", siteID).Msg("site UUID resolved")

		zones, err := zm.ctrl.DiscoverZones(ctx, site)
		if err != nil {
			return fmt.Errorf("discover firewall zones for site %q: %w", site, err)
		}
		zm.log.Info().Str("site", site).Int("zone_count", len(zones)).Msg("zone discovery complete")
		if err := validateZoneNetworks(site, pairs, zones); err != nil {
			return err
		}

		// Emit per-zone debug log when log level is DEBUG.
		if zm.log.GetLevel() <= zerolog.DebugLevel {
			for _, z := range zones {
				zm.log.Debug().
					Str("site", site).
					Str("zone_name", z.Name).
					Str("zone_id", z.ID).
					Str("origin", z.Origin).
					Msg("discovered zone")
			}
		}

		// Populate zone cache for this site.
		siteZones := make(map[string]string)
		for _, pair := range pairs {
			for _, name := range []string{pair.Src, pair.Dst} {
				if _, ok := siteZones[name]; ok {
					continue
				}
				id, err := zm.ctrl.GetZoneID(ctx, site, name)
				if err != nil {
					return fmt.Errorf("cache zone %q for site %q: %w", name, site, err)
				}
				siteZones[name] = id
			}
		}

		// Ensure port TMLs for zone pairs that have port filters configured.
		sitePortTMLs, err := zm.ensurePortTMLs(ctx, site, pairs)
		if err != nil {
			return fmt.Errorf("ensure port TMLs for site %q: %w", site, err)
		}

		zm.mu.Lock()
		if zm.zoneCache == nil {
			zm.zoneCache = make(map[string]map[string]string)
		}
		if zm.portTMLCache == nil {
			zm.portTMLCache = make(map[string]map[string]portTMLIDs)
		}
		zm.zoneCache[site] = siteZones
		zm.portTMLCache[site] = sitePortTMLs
		zm.mu.Unlock()
	}
	return nil
}

// Reload updates the zone pair configuration and repopulates the zone ID cache
// for all given sites. pairs holds the pairs of every site; each site uses the
// ones config.PairsForSite resolves for it. All zone IDs are resolved into a
// staging map first; the live cache is updated only if every zone resolves
// successfully (validate-then-commit), and only if no site is left without a
// pair. Safe to call concurrently with read operations.
func (zm *ZoneManager) Reload(ctx context.Context, sites []string, pairs []config.ZonePair) error {
	if len(pairs) == 0 {
		return fmt.Errorf("reload: %w", errNoZonePairs)
	}
	for _, site := range sites {
		if err := zm.validateNames(site, config.PairsForSite(pairs, site)); err != nil {
			return err
		}
		if len(config.PairsForSite(pairs, site)) == 0 {
			return fmt.Errorf("reload site %q: %w", site, errNoZonePairs)
		}
	}
	zm.opMu.Lock()
	defer zm.opMu.Unlock()
	// Stage all resolutions before acquiring the write lock.
	staged := make(map[string]map[string]string, len(sites))
	stagedPorts := make(map[string]map[string]portTMLIDs, len(sites))

	for _, site := range sites {
		sitePairs := config.PairsForSite(pairs, site)
		// 1A: Evict stale cache entries so GetZoneID hits the API.
		zm.ctrl.InvalidateZoneCache(site)
		zones, err := zm.ctrl.DiscoverZones(ctx, site)
		if err != nil {
			return fmt.Errorf("discover firewall zones for site %q: %w", site, err)
		}
		if err := validateZoneNetworks(site, sitePairs, zones); err != nil {
			return err
		}

		siteZones := make(map[string]string)
		for _, pair := range sitePairs {
			for _, name := range []string{pair.Src, pair.Dst} {
				if _, ok := siteZones[name]; ok {
					continue
				}
				id, err := zm.ctrl.GetZoneID(ctx, site, name)
				if err != nil {
					zm.log.Warn().Err(err).Str("site", site).Str("zone", name).
						Msg("reload: failed to resolve zone ID; aborting update for this site")
					return fmt.Errorf("reload zone %q for site %q: %w", name, site, err)
				}
				siteZones[name] = id
			}
		}

		staged[site] = siteZones
	}
	for _, site := range sites {
		ports, err := zm.ensurePortTMLs(ctx, site, config.PairsForSite(pairs, site))
		if err != nil {
			return fmt.Errorf("reload port and destination IP filters for site %q: %w", site, err)
		}
		stagedPorts[site] = ports
	}

	// Commit validated sites atomically.
	if len(staged) > 0 {
		zm.mu.Lock()
		if zm.zoneCache == nil {
			zm.zoneCache = make(map[string]map[string]string)
		}
		if zm.portTMLCache == nil {
			zm.portTMLCache = make(map[string]map[string]portTMLIDs)
		}
		for site, siteZones := range staged {
			zm.zoneCache[site] = siteZones
			zm.portTMLCache[site] = stagedPorts[site]
		}
		zm.cfg.ZonePairs = pairs
		zm.mu.Unlock()
	}

	return nil
}

// CheckZones reports an error naming the first of names that is not a zone of
// site, read fresh from the controller. A setting that names zones, such as
// CLOUDFLARE_ZONE_PAIRS, is checked with it before it is applied. A site on
// the legacy firewall has no zones and passes: the setting does not apply
// to it.
func (zm *ZoneManager) CheckZones(ctx context.Context, site string, names []string) error {
	zm.ctrl.InvalidateZoneCache(site)
	for _, name := range names {
		_, err := zm.ctrl.GetZoneID(ctx, site, name)
		if controller.ZoneFirewallNotConfigured(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("resolve zone %q for site %q: %w", name, site, err)
		}
	}
	return nil
}

func validateZoneNetworks(site string, pairs []config.ZonePair, zones []controller.Zone) error {
	used := make(map[string]bool, len(pairs)*2)
	for _, pair := range pairs {
		used[pair.Src] = true
		used[pair.Dst] = true
	}
	for _, zone := range zones {
		if !used[zone.Name] || zone.NetworkIDs == nil {
			continue
		}
		if strings.EqualFold(zone.Name, "External") || strings.EqualFold(zone.Name, "Gateway") {
			continue
		}
		if len(zone.NetworkIDs) == 0 {
			return fmt.Errorf("configured firewall zone %q at site %q has no networks", zone.Name, site)
		}
	}
	return nil
}

// zoneMapForSite returns the cached zone name -> ID map for site, having
// verified that the src/dst zones of every pair of the site are present in it.
func (zm *ZoneManager) zoneMapForSite(site string) (map[string]string, error) {
	zm.mu.RLock()
	zoneMap, ok := zm.zoneCache[site]
	zm.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("zone cache not populated for site %q — was Bootstrap called?", site)
	}
	for _, pair := range zm.sitePairs(site) {
		if _, ok := zoneMap[pair.Src]; !ok {
			return nil, fmt.Errorf("zone %q not in cache for site %q", pair.Src, site)
		}
		if _, ok := zoneMap[pair.Dst]; !ok {
			return nil, fmt.Errorf("zone %q not in cache for site %q", pair.Dst, site)
		}
	}
	return zoneMap, nil
}

// cleanupOrphanedBlockPolicies deletes block zone policies whose names are no
// longer in expectedNames — meaning the zone pair they belong to was removed
// from config. Two complementary sweeps are performed:
//
//   - bbolt sweep: removes policies tracked in bbolt (mode "zone") that are no
//     longer expected. Cleans both the API object and the bbolt record.
//   - API sweep: removes block policies with the managed description and name
//     prefix that are not in expectedNames, even without a bbolt record.
func (zm *ZoneManager) cleanupOrphanedBlockPolicies(ctx context.Context, site string, expectedNames map[string]bool, existingByID map[string]controller.ZonePolicy) error {
	deletedIDs := make(map[string]bool)
	var cleanupErrors []error

	// Pass 1 — bbolt-based: handles the normal case where bbolt tracks the policy.
	allBbolt, err := zm.store.ListPolicies()
	if err != nil {
		return fmt.Errorf("orphan cleanup: list policies: %w", err)
	} else {
		for key, rec := range allBbolt {
			if rec.Site != site || rec.Mode != "zone" {
				continue
			}
			name := cacheName(key)
			if expectedNames[name] {
				continue
			}
			// Orphan: in bbolt for this site but not expected by current config.
			if p, exists := existingByID[rec.UnifiID]; exists && p.Name == name && p.Action == "BLOCK" {
				if delErr := zm.ctrl.DeleteZonePolicy(ctx, site, rec.UnifiID); delErr != nil {
					zm.log.Warn().Err(delErr).Str("policy", name).Msg("failed to delete orphaned zone policy")
					cleanupErrors = append(cleanupErrors, fmt.Errorf("delete orphaned zone policy %s: %w", name, delErr))
					continue
				} else {
					zm.log.Info().Str("policy", name).Str("site", site).
						Msg("deleted orphaned zone policy (zone pair removed from config)")
					deletedIDs[rec.UnifiID] = true
				}
			}
			// Keep the cache record if deletion failed so the next reconcile retries it.
			if delErr := zm.store.DeletePolicy(key); delErr != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("remove cached policy %s: %w", name, delErr))
			}
		}
	}

	// Pass 2 — API-based: catches orphans that have no bbolt record (wiped bbolt,
	// prior bouncer version, or leftover from a mode switch).
	// Guards: description AND action must match what the bouncer creates — this
	// ensures a user-created ALLOW/REJECT policy with our description is never touched.
	for id, p := range existingByID {
		if deletedIDs[id] {
			continue // already handled in pass 1
		}
		if p.Description != zm.cfg.Description {
			continue
		}
		if strings.HasPrefix(p.Name, stagedPolicyPrefix) {
			continue // a staged replacement may be the shard's only block; cleanupStagedPolicies decides
		}
		if prefix := zm.namer.PolicyPrefix(); prefix == "" || !strings.HasPrefix(p.Name, prefix) {
			continue // without a bbolt record, description alone does not prove ownership
		}
		if p.Action != "BLOCK" {
			continue // the block manager only ever creates BLOCK zone policies
		}
		if expectedNames[p.Name] {
			continue
		}
		if delErr := zm.ctrl.DeleteZonePolicy(ctx, site, id); delErr != nil {
			zm.log.Warn().Err(delErr).Str("policy", p.Name).Str("site", site).
				Msg("failed to delete API-orphaned zone policy")
			cleanupErrors = append(cleanupErrors, fmt.Errorf("delete API-orphaned zone policy %s: %w", p.Name, delErr))
			continue
		} else {
			zm.log.Info().Str("policy", p.Name).Str("site", site).
				Msg("deleted API-orphaned zone policy (matches managed description, not in current config)")
		}
		// Clean up any stale bbolt entry that may exist under this name.
		_ = deleteCachedPolicy(zm.store, site, p.Name)
	}
	return errors.Join(cleanupErrors...)
}

// DeletePoliciesForShard deletes the recorded zone policies of a shard across
// all zone pairs before its list, groupID, is pruned or drained. A policy that
// has become the user's (see ownsRecordedPolicy) is kept and only its record
// is dropped.
func (zm *ZoneManager) DeletePoliciesForShard(ctx context.Context, site, groupID string, ipv6 bool, shardIdx int) error {
	zm.opMu.Lock()
	defer zm.opMu.Unlock()
	var existingByID map[string]controller.ZonePolicy
	for _, pair := range zm.sitePairs(site) {
		policyName, err := zm.policyName(site, pair, ipv6, shardIdx)
		if err != nil {
			return err
		}

		existing, lookupErr := getCachedPolicy(zm.store, site, policyName)
		if lookupErr != nil {
			return fmt.Errorf("lookup policy %s: %w", policyName, lookupErr)
		}

		if existing == nil || existing.UnifiID == "" {
			continue // Already gone
		}

		if existingByID == nil {
			if existingByID, err = zm.policiesByID(controller.FreshListing(ctx), site); err != nil {
				return fmt.Errorf("list zone policies for site %s: %w", site, err)
			}
		}
		deleted, err := zm.deleteRecordedPolicy(ctx, site, policyName, existing.UnifiID, existingByID, map[string]struct{}{groupID: {}})
		if err != nil {
			return err
		}

		if err := deleteCachedPolicy(zm.store, site, policyName); err != nil {
			zm.log.Warn().Err(err).Str("policy", policyName).Msg("failed to delete policy from bbolt")
		}

		if deleted {
			zm.log.Info().Str("name", policyName).Msg("deleted zone policy for pruned shard")
		}
	}
	return nil
}

// deleteRecordedPolicy deletes the policy the database records as name with
// the given ID, provided existingByID, a listing taken for this delete, still
// shows it as the bouncer's. It reports false, having deleted nothing, when
// the policy is gone or has become the user's; the caller drops the record
// either way.
func (zm *ZoneManager) deleteRecordedPolicy(ctx context.Context, site, name, id string,
	existingByID map[string]controller.ZonePolicy, listIDs map[string]struct{},
) (bool, error) {
	p, listed := existingByID[id]
	if !listed {
		return false, nil
	}
	if !zm.ownsRecordedPolicy(p, name, listIDs) {
		zm.log.Warn().Str("policy", name).Str("id", id).Str("current_name", p.Name).Str("site", site).
			Msg("zone policy was renamed and changed outside the bouncer; keeping it")
		return false, nil
	}
	if err := zm.ctrl.DeleteZonePolicy(ctx, site, id); err != nil {
		var missing *controller.ErrNotFound
		if !errors.As(err, &missing) {
			return false, fmt.Errorf("delete zone policy %s: %w", name, err)
		}
	}
	return true, nil
}

// DeletePolicies removes the recorded zone policies of a site, whose shard
// lists are listIDs. A policy that has become the user's (see
// ownsRecordedPolicy) is kept and only its record is dropped.
func (zm *ZoneManager) DeletePolicies(ctx context.Context, site string, listIDs map[string]struct{}) error {
	policies, err := zm.store.ListPolicies()
	if err != nil {
		return err
	}
	maps.DeleteFunc(policies, func(_ string, rec storage.PolicyRecord) bool {
		return rec.Site != site || rec.Mode != "zone"
	})
	if len(policies) == 0 {
		return nil
	}
	existingByID, err := zm.policiesByID(controller.FreshListing(ctx), site)
	if err != nil {
		return fmt.Errorf("list zone policies for site %s: %w", site, err)
	}
	var errs []error
	for key, rec := range policies {
		name := cacheName(key)
		if _, err := zm.deleteRecordedPolicy(ctx, site, name, rec.UnifiID, existingByID, listIDs); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := zm.store.DeletePolicy(key); err != nil {
			errs = append(errs, fmt.Errorf("remove zone policy %s from storage: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func (zm *ZoneManager) validateNames(site string, pairs []config.ZonePair) error {
	seen := map[string]string{}
	for _, p := range pairs {
		for _, v6 := range []bool{false, true} {
			if v6 && zm.cfg.IPv6Disabled || !pairCoversFamily(p, v6) {
				continue
			}
			for idx := range 2 {
				name, err := zm.policyName(site, p, v6, idx)
				if err != nil {
					return err
				}
				desc := fmt.Sprintf("%s -> %s egress=%t %s shard %d", p.Src, p.Dst, p.Egress, Family(v6), idx)
				if prev, ok := seen[name]; ok {
					return fmt.Errorf("site %s policy name %q collides for %s and %s", site, name, prev, desc)
				}
				seen[name] = desc
			}
		}
	}
	return nil
}

// ManagedSites selects only zone sites that were bootstrapped.
func (zm *ZoneManager) ManagedSites(sites []string) []string {
	zm.mu.RLock()
	defer zm.mu.RUnlock()
	if zm.zoneCache == nil {
		return sites
	}
	var out []string
	for _, site := range sites {
		if _, ok := zm.zoneCache[site]; ok {
			out = append(out, site)
		}
	}
	return out
}
