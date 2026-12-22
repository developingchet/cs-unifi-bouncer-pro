package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

// policiesByID lists all zone policies for site and indexes them by ID.
func (zm *ZoneManager) policiesByID(ctx context.Context, site string) (map[string]controller.ZonePolicy, error) {
	policies, err := zm.ctrl.ListZonePolicies(ctx, site)
	if err != nil {
		return nil, err
	}
	existingByID := make(map[string]controller.ZonePolicy, len(policies))
	for _, p := range policies {
		existingByID[p.ID] = p
	}
	return existingByID, nil
}

// EnsurePolicies idempotently creates zone policies for each shard and each
// zone pair of site, and removes the site's block policies of pairs that no
// longer apply to it.
func (zm *ZoneManager) EnsurePolicies(ctx context.Context, site string, v4Shards, v6Shards *ShardManager) error {
	zm.opMu.Lock()
	defer zm.opMu.Unlock()
	pairs := zm.sitePairs(site)
	if len(pairs) == 0 {
		return errNoZonePairs
	}
	zoneMap, err := zm.zoneMapForSite(site)
	if err != nil {
		return err
	}

	// Refresh filter IDs before rendering policies. A list can change in place.
	filters, err := zm.ensurePortTMLs(ctx, site, pairs)
	if err != nil {
		return fmt.Errorf("verify filters for site %s: %w", site, err)
	}
	zm.mu.Lock()
	if zm.portTMLCache == nil {
		zm.portTMLCache = map[string]map[string]portTMLIDs{}
	}
	zm.portTMLCache[site] = filters
	zm.mu.Unlock()
	existingByID, err := zm.policiesByID(ctx, site)
	if err != nil {
		return err
	}

	// Build the set of all policy names expected by the current config so that
	// cleanupOrphanedBlockPolicies can identify policies from removed zone pairs.
	expectedNames := make(map[string]bool)
	for _, pair := range pairs {
		for _, ipv6 := range []bool{false, true} {
			sm := v4Shards
			if ipv6 {
				sm = v6Shards
			}
			if sm == nil || !pairCoversFamily(pair, ipv6) {
				continue
			}
			for _, ref := range sm.OwnedRefs() {
				name, err := zm.policyName(site, pair, ipv6, ref.Index)
				if err != nil {
					return err
				}
				if expectedNames[name] {
					return fmt.Errorf("duplicate rendered policy name %q for site %s", name, site)
				}
				expectedNames[name] = true
			}
		}
	}

	// One shard the controller refuses must not leave every later shard
	// without a policy, so failures are collected and the rest carry on.
	var failed []error
	for _, pair := range pairs {
		if pairCoversFamily(pair, false) {
			failed = append(failed, zm.ensurePoliciesForPair(ctx, site, pair, zoneMap, existingByID, false, v4Shards)...)
		}
		if v6Shards != nil && pairCoversFamily(pair, true) {
			failed = append(failed, zm.ensurePoliciesForPair(ctx, site, pair, zoneMap, existingByID, true, v6Shards)...)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Remove any block policies that were managed by this bouncer but whose
	// zone pair no longer applies to this site.
	if len(failed) > 0 {
		return provisionFailure(failed)
	}
	if err := zm.cleanupOrphanedBlockPolicies(ctx, site, expectedNames, existingByID); err != nil {
		return err
	}
	if err := zm.cleanupStagedPolicies(ctx, site, drainingGroupIDs(v4Shards, v6Shards), existingByID); err != nil {
		return fmt.Errorf("clean up staged zone policies for site %s: %w", site, err)
	}
	zm.mu.RLock()
	portIDs := zm.portTMLCache[site]
	zm.mu.RUnlock()
	if err := zm.cleanupOrphanedPortTMLs(ctx, site, portIDs); err != nil {
		return err
	}
	zm.recordZonePolicies(site, expectedNames, existingByID)
	return provisionFailure(failed)
}

// ensurePoliciesForPair ensures the block policy of every active shard for one
// zone pair. It returns one error per shard that failed; those shards are
// marked so the next sync retries them.
func (zm *ZoneManager) ensurePoliciesForPair(ctx context.Context, site string, pair config.ZonePair, zoneMap map[string]string, existingByID map[string]controller.ZonePolicy, ipv6 bool, sm *ShardManager) []error {
	var failed []error
	firstCreate := true
	for _, ref := range sm.GroupRefs() {
		if ctx.Err() != nil {
			return failed
		}
		created, err := zm.ensureShardPolicy(ctx, site, pair, zoneMap, existingByID, ipv6, ref, !firstCreate)
		if err != nil {
			sm.MarkUnprovisioned(ref.Index)
			failed = append(failed, &shardError{family: Family(ipv6), index: ref.Index, scope: pair.Src + "->" + pair.Dst, err: err})
			continue
		}
		if created {
			firstCreate = false
		}
	}
	return failed
}

func (zm *ZoneManager) ensureShardPolicy(ctx context.Context, site string, pair config.ZonePair, zoneMap map[string]string,
	existingByID map[string]controller.ZonePolicy, ipv6 bool, ref GroupRef, delay bool,
) (bool, error) {
	desired, err := zm.desiredPolicy(site, pair, zoneMap, ipv6, ref.Index, ref.ID)
	if err != nil {
		return false, err
	}
	return zm.ensurePolicy(ctx, site, desired, existingByID, delay)
}

// policyName names the block policy of one shard and zone pair.
func (zm *ZoneManager) policyName(site string, pair config.ZonePair, ipv6 bool, shardIdx int) (string, error) {
	data := NameData{Family: Family(ipv6), Index: shardIdx, Site: site, SrcZone: pair.Src, DstZone: pair.Dst}
	if pair.Egress {
		return zm.namer.EgressPolicyName(data)
	}
	return zm.namer.PolicyName(data)
}

// desiredPolicy renders the block policy the bouncer maintains for one shard
// and zone pair. An inbound policy matches the shard list as the source; an
// egress policy matches it as the destination.
func (zm *ZoneManager) desiredPolicy(site string, pair config.ZonePair, zoneMap map[string]string, ipv6 bool, shardIdx int, groupID string) (controller.ZonePolicy, error) {
	name, err := zm.policyName(site, pair, ipv6, shardIdx)
	if err != nil {
		return controller.ZonePolicy{}, err
	}
	if groupID == "" {
		return controller.ZonePolicy{}, fmt.Errorf("shard %d for %s->%s has empty TML ID — cannot create block policy without an address filter", shardIdx, pair.Src, pair.Dst)
	}
	ipVersion := "IPV4"
	if ipv6 {
		ipVersion = "IPV6"
	}
	policy := controller.ZonePolicy{
		Name:           name,
		Enabled:        true,
		Action:         "BLOCK",
		Description:    zm.cfg.Description,
		SrcZone:        zoneMap[pair.Src],
		DstZone:        zoneMap[pair.Dst],
		IPVersion:      ipVersion,
		LoggingEnabled: zm.cfg.LogDrops,
	}
	zm.mu.RLock()
	ids, filtered := zm.portTMLCache[site][filterKey(pair)]
	zm.mu.RUnlock()
	if filtered {
		policy.SrcPortTMLID = ids.SrcTMLID
		policy.DstPortTMLID = ids.DstTMLID
	}
	if pair.Egress {
		policy.DstIPTMLID = groupID
		policy.ConnectionStateFilter = append([]string(nil), zm.cfg.EgressConnectionStates...)
		return policy, nil
	}
	policy.TrafficMatchingListIDs = []string{groupID}
	policy.ConnectionStateFilter = append([]string(nil), zm.cfg.ConnectionStates...)
	if filtered {
		policy.DstIPTMLID = ids.dstIPTML(ipv6)
	}
	return policy, nil
}

// policyListID returns the list a block policy matches addresses against:
// the source list, or for an egress policy, which has none, the destination
// list.
func policyListID(p controller.ZonePolicy) string {
	if len(p.TrafficMatchingListIDs) > 0 {
		return p.TrafficMatchingListIDs[0]
	}
	return p.DstIPTMLID
}

// sourceListID returns the source list of p, or "" for a policy without one.
func sourceListID(p controller.ZonePolicy) string {
	if len(p.TrafficMatchingListIDs) > 0 {
		return p.TrafficMatchingListIDs[0]
	}
	return ""
}

// ensurePolicy makes the controller hold desired: it adopts a policy with the
// same name, repairs one whose name or settings drifted, and otherwise creates
// it.
// existingByID is the site's current policy list and is kept up to date.
// delay pauses before a create. It reports whether a policy was created.
func (zm *ZoneManager) ensurePolicy(ctx context.Context, site string, desired controller.ZonePolicy,
	existingByID map[string]controller.ZonePolicy, delay bool,
) (bool, error) {
	name := desired.Name
	id, err := zm.resolvePolicyID(site, desired, existingByID)
	if err != nil {
		return false, err
	}
	if id != "" {
		gone, err := zm.repairPolicy(ctx, site, existingByID[id], desired, existingByID)
		if err != nil || !gone {
			return false, err
		}
	}

	if delay && zm.cfg.APIWriteDelay > 0 {
		select {
		case <-time.After(zm.cfg.APIWriteDelay):
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	created, err := zm.ctrl.CreateZonePolicy(ctx, site, desired)
	if err != nil {
		var conflict *controller.ErrConflict
		if !errors.As(err, &conflict) {
			return false, fmt.Errorf("create zone policy %s: %w", name, err)
		}
		recovered, found, lookupErr := zm.lookupPolicyByName(ctx, site, name)
		if lookupErr != nil || !found {
			return false, fmt.Errorf("create zone policy %s: %w", name, err)
		}
		if err := zm.checkPolicyDescription(recovered); err != nil {
			return false, err
		}
		zm.log.Warn().Str("policy", name).Str("id", recovered.ID).
			Msg("zone policy already exists (conflict); recovering it")
		if err := setCachedPolicy(zm.store, site, name, storage.PolicyRecord{UnifiID: recovered.ID, Site: site, Mode: "zone"}); err != nil {
			return false, fmt.Errorf("cache recovered zone policy %s: %w", name, err)
		}
		gone, err := zm.repairPolicy(ctx, site, recovered, desired, existingByID)
		if err == nil && gone {
			err = fmt.Errorf("zone policy %s disappeared during conflict recovery", name)
		}
		return false, err
	}
	existingByID[created.ID] = created
	if err := setCachedPolicy(zm.store, site, name, storage.PolicyRecord{UnifiID: created.ID, Site: site, Mode: "zone"}); err != nil {
		zm.log.Warn().Err(err).Str("policy", name).Msg("failed to cache policy in bbolt")
	}
	zm.log.Info().Str("name", name).Str("id", created.ID).
		Str("src", desired.SrcZone).Str("dst", desired.DstZone).Msg("created zone policy")
	// A replacement interrupted after deleting the old policy leaves its staged copy.
	return true, zm.dropStagedPolicy(ctx, site, desired, existingByID)
}

// resolvePolicyID returns the ID of the listed policy that is desired,
// preferring the cached ID and adopting an uncached policy with its name and
// the managed description. A policy renamed in the UniFi UI is still the
// bouncer's own when ownsRecordedPolicy accepts it; any other policy under the
// cached ID is left alone and its record is dropped, so that nothing deletes
// it by that record. It returns "" when no such policy is listed.
func (zm *ZoneManager) resolvePolicyID(site string, desired controller.ZonePolicy, existingByID map[string]controller.ZonePolicy) (string, error) {
	name := desired.Name
	var renamed controller.ZonePolicy
	cached, err := getCachedPolicy(zm.store, site, name)
	if err != nil {
		return "", fmt.Errorf("lookup policy %s: %w", name, err)
	}
	if cached != nil {
		if p, ok := existingByID[cached.UnifiID]; ok && p.ID != "" {
			if p.Name == name {
				return p.ID, nil
			}
			renamed = p
		}
	}
	for _, candidate := range existingByID {
		if candidate.Name != name {
			continue
		}
		if err := zm.checkPolicyDescription(candidate); err != nil {
			return "", err
		}
		if err := setCachedPolicy(zm.store, site, name, storage.PolicyRecord{UnifiID: candidate.ID, Site: site, Mode: "zone"}); err != nil {
			return "", fmt.Errorf("cache existing zone policy %s: %w", name, err)
		}
		return candidate.ID, nil
	}
	if renamed.ID == "" {
		return "", nil
	}
	if cached.Mode != "zone" || !zm.ownsRecordedPolicy(renamed, name, map[string]struct{}{policyListID(desired): {}}) {
		zm.log.Warn().Str("policy", name).Str("id", renamed.ID).Str("current_name", renamed.Name).Str("site", site).
			Msg("zone policy was renamed and changed outside the bouncer; creating a new one")
		if err := deleteCachedPolicy(zm.store, site, name); err != nil {
			return "", fmt.Errorf("drop the record of zone policy %s: %w", name, err)
		}
		return "", nil
	}
	zm.log.Warn().Str("policy", name).Str("id", renamed.ID).Str("current_name", renamed.Name).Str("site", site).
		Msg("zone policy was renamed outside the bouncer; restoring its name")
	return renamed.ID, nil
}

// checkPolicyDescription returns an error when p, which has the name of one of
// the bouncer's policies but no record, does not carry the managed description.
// Such a policy is someone else's and must not be changed.
func (zm *ZoneManager) checkPolicyDescription(p controller.ZonePolicy) error {
	if p.Description != zm.cfg.Description {
		return fmt.Errorf("policy %s exists with a different description", p.Name)
	}
	return nil
}

// ownsRecordedPolicy reports whether p, the policy recorded as name, is still
// the bouncer's: it has that name, or was only renamed in the UniFi UI and
// still blocks one of listIDs under the managed description.
func (zm *ZoneManager) ownsRecordedPolicy(p controller.ZonePolicy, name string, listIDs map[string]struct{}) bool {
	if p.Name == name {
		return true
	}
	listID := policyListID(p)
	_, own := listIDs[listID]
	return own && listID != "" && p.Action == "BLOCK" && p.Description == zm.cfg.Description
}

// repairPolicy brings current in line with desired. It reports gone when the
// controller confirms current no longer exists, so the caller recreates it.
func (zm *ZoneManager) repairPolicy(ctx context.Context, site string, current, desired controller.ZonePolicy,
	existingByID map[string]controller.ZonePolicy,
) (bool, error) {
	existingByID[current.ID] = current
	if !needsUpdateZonePolicy(current, desired) {
		zm.log.Debug().Str("policy", desired.Name).Msg("zone policy already exists")
		return false, nil
	}
	zm.log.Info().Str("policy", desired.Name).Msg("zone policy settings drifted; repairing")
	// A PUT carries no port or destination filters and the controller drops
	// them, so a filtered policy is always replaced, never updated.
	if hasFilters(desired) || current.SrcPortTMLID != desired.SrcPortTMLID || current.DstPortTMLID != desired.DstPortTMLID || current.DstIPTMLID != desired.DstIPTMLID {
		return false, zm.replacePolicy(ctx, site, current, desired, existingByID)
	}
	updated := desired
	updated.ID = current.ID
	updated.Index = current.Index
	updated.ReportFlowEnabled = current.ReportFlowEnabled
	err := zm.ctrl.UpdateZonePolicy(ctx, site, updated)
	if err == nil {
		existingByID[updated.ID] = updated
		return false, nil
	}
	var nf *controller.ErrNotFound
	if !errors.As(err, &nf) {
		zm.log.Warn().Err(err).Str("policy", desired.Name).Str("site", site).Msg("controller rejected zone policy update")
		return false, fmt.Errorf("update zone policy %s: %w", desired.Name, err)
	}
	return zm.confirmPolicyGone(ctx, site, desired.Name, current, existingByID)
}

// hasFilters reports whether p carries port or destination filters, which the
// controller's PUT endpoint cannot set.
func hasFilters(p controller.ZonePolicy) bool {
	return p.SrcPortTMLID != "" || p.DstPortTMLID != "" || p.DstIPTMLID != ""
}

// replacePolicy swaps current for desired without a PUT, which would drop the
// port and destination filters. A copy is staged under a temporary name first
// so the shard stays covered while the old policy is deleted and desired is
// created under its own name; the staged copy is removed last.
func (zm *ZoneManager) replacePolicy(ctx context.Context, site string, current, desired controller.ZonePolicy,
	existingByID map[string]controller.ZonePolicy,
) error {
	name := desired.Name
	desired.ReportFlowEnabled = current.ReportFlowEnabled
	staged, err := zm.stageReplacementPolicy(ctx, site, desired, existingByID)
	if err != nil {
		return fmt.Errorf("stage replacement for zone policy %s: %w", name, err)
	}
	if err := zm.ctrl.DeleteZonePolicy(ctx, site, current.ID); err != nil {
		var nf *controller.ErrNotFound
		if !errors.As(err, &nf) {
			return fmt.Errorf("delete old zone policy %s after staging replacement: %w", name, err)
		}
	}
	delete(existingByID, current.ID)
	if err := deleteCachedPolicy(zm.store, site, name); err != nil {
		return fmt.Errorf("clear cached zone policy %s: %w", name, err)
	}
	created, err := zm.ctrl.CreateZonePolicy(ctx, site, desired)
	if err != nil {
		return fmt.Errorf("create replacement zone policy %s: %w", name, err)
	}
	existingByID[created.ID] = created
	if err := setCachedPolicy(zm.store, site, name, storage.PolicyRecord{UnifiID: created.ID, Site: site, Mode: "zone"}); err != nil {
		return fmt.Errorf("cache replacement zone policy %s: %w", name, err)
	}
	return zm.deleteStagedPolicy(ctx, site, staged, existingByID)
}

// dropStagedPolicy deletes the staged copy of desired, if one is listed. It is
// called once desired exists under its own name.
func (zm *ZoneManager) dropStagedPolicy(ctx context.Context, site string, desired controller.ZonePolicy,
	existingByID map[string]controller.ZonePolicy,
) error {
	stagedName := stagedPolicyName(desired)
	for _, p := range existingByID {
		if p.Name == stagedName {
			return zm.deleteStagedPolicy(ctx, site, p, existingByID)
		}
	}
	return nil
}

func (zm *ZoneManager) deleteStagedPolicy(ctx context.Context, site string, staged controller.ZonePolicy,
	existingByID map[string]controller.ZonePolicy,
) error {
	if err := zm.ctrl.DeleteZonePolicy(ctx, site, staged.ID); err != nil {
		var nf *controller.ErrNotFound
		if !errors.As(err, &nf) {
			return fmt.Errorf("delete staged zone policy %s: %w", staged.Name, err)
		}
	}
	delete(existingByID, staged.ID)
	return nil
}

// stagedPolicyName is the temporary name a replacement for desired is staged
// under; it changes with the shard list and filters.
func stagedPolicyName(desired controller.ZonePolicy) string {
	parts := []string{desired.Name, desired.SrcZone, desired.DstZone, desired.IPVersion,
		sourceListID(desired), desired.SrcPortTMLID, desired.DstPortTMLID, desired.DstIPTMLID}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return stagedPolicyPrefix + hex.EncodeToString(digest[:10])
}

const stagedPolicyPrefix = "crowdsec-policy-stage-"

// RecreatePolicies replaces each block policy in ids with an identical copy.
// The controller evaluates policies in creation order, so a recreated block
// moves behind policies created since, such as a Cloudflare ALLOW added for
// the same zone pair. The shard stays covered throughout: the copy is staged
// before the old policy is deleted. Only policies this bouncer owns are
// recreated; any other ID is an error.
func (zm *ZoneManager) RecreatePolicies(ctx context.Context, site string, ids []string) error {
	zm.opMu.Lock()
	defer zm.opMu.Unlock()

	existingByID, err := zm.policiesByID(ctx, site)
	if err != nil {
		return fmt.Errorf("list zone policies for site %s: %w", site, err)
	}
	var errs []error
	for _, id := range ids {
		current, found := existingByID[id]
		if !found {
			errs = append(errs, fmt.Errorf("zone policy %s not found in site %s", id, site))
			continue
		}
		if !zm.ownsBlockPolicy(current) {
			errs = append(errs, fmt.Errorf("zone policy %s in site %s is not managed by this bouncer", current.Name, site))
			continue
		}
		desired := current
		desired.ID = ""
		desired.Index = nil
		if err := zm.replacePolicy(ctx, site, current, desired, existingByID); err != nil {
			errs = append(errs, fmt.Errorf("recreate zone policy %s: %w", current.Name, err))
			continue
		}
		zm.log.Info().Str("policy", current.Name).Str("site", site).
			Msg("recreated zone policy so it follows newer policies for its zone pair")
	}
	return errors.Join(errs...)
}

// ownsBlockPolicy reports whether p is a block policy this bouncer keeps under
// its own name. Staged copies are transient and excluded.
func (zm *ZoneManager) ownsBlockPolicy(p controller.ZonePolicy) bool {
	prefix := zm.namer.PolicyPrefix()
	return p.Action == "BLOCK" && p.Description == zm.cfg.Description &&
		prefix != "" && strings.HasPrefix(p.Name, prefix) && !strings.HasPrefix(p.Name, stagedPolicyPrefix)
}

// confirmPolicyGone handles a 404 on updating current, the policy recorded as
// name. A restarting controller answers 404 for everything, so the policy
// counts as deleted only when a fresh listing shows neither its ID nor its
// name. Otherwise it returns an error and the next pass retries, which never
// creates a duplicate.
func (zm *ZoneManager) confirmPolicyGone(ctx context.Context, site, name string, current controller.ZonePolicy,
	existingByID map[string]controller.ZonePolicy,
) (bool, error) {
	listed, found, err := zm.lookupPolicy(ctx, site, func(p controller.ZonePolicy) bool {
		return p.ID == current.ID || p.Name == name
	})
	if err != nil {
		return false, fmt.Errorf("zone policy %s returned 404 and could not be re-listed (controller restarting?): %w", name, err)
	}
	if found {
		if listed.ID != current.ID {
			delete(existingByID, current.ID)
			existingByID[listed.ID] = listed
			if err := setCachedPolicy(zm.store, site, name, storage.PolicyRecord{UnifiID: listed.ID, Site: site, Mode: "zone"}); err != nil {
				return false, fmt.Errorf("cache relisted zone policy %s: %w", name, err)
			}
		}
		return false, fmt.Errorf("zone policy %s returned 404 but is still listed; retrying next sync", name)
	}
	zm.log.Warn().Str("policy", name).Str("id", current.ID).Msg("zone policy was deleted outside the bouncer; recreating it")
	delete(existingByID, current.ID)
	if err := deleteCachedPolicy(zm.store, site, name); err != nil {
		return false, fmt.Errorf("clear cached zone policy %s: %w", name, err)
	}
	return true, nil
}

// stageReplacementPolicy provisions the desired filters under a temporary
// managed name before the old policy is removed. A retry reuses an existing
// stage only when it still targets the same group and filters.
func (zm *ZoneManager) stageReplacementPolicy(ctx context.Context, site string, desired controller.ZonePolicy, existingByID map[string]controller.ZonePolicy) (controller.ZonePolicy, error) {
	stagedName := stagedPolicyName(desired)
	stagedDesired := desired
	stagedDesired.Name = stagedName
	reuse := func(candidate controller.ZonePolicy) (controller.ZonePolicy, error) {
		if !slices.Equal(candidate.TrafficMatchingListIDs, desired.TrafficMatchingListIDs) ||
			candidate.SrcPortTMLID != desired.SrcPortTMLID || candidate.DstPortTMLID != desired.DstPortTMLID || candidate.DstIPTMLID != desired.DstIPTMLID {
			return controller.ZonePolicy{}, fmt.Errorf("staged policy %s has unexpected group or filter IDs", stagedName)
		}
		return candidate, nil
	}
	for _, candidate := range existingByID {
		if candidate.Name == stagedName {
			return reuse(candidate)
		}
	}
	staged, err := zm.ctrl.CreateZonePolicy(ctx, site, stagedDesired)
	if err == nil {
		return staged, nil
	}
	var conflict *controller.ErrConflict
	if !errors.As(err, &conflict) {
		return controller.ZonePolicy{}, fmt.Errorf("create staged policy %s: %w", stagedName, err)
	}
	policies, listErr := zm.ctrl.ListZonePolicies(controller.FreshListing(ctx), site)
	if listErr != nil {
		return controller.ZonePolicy{}, fmt.Errorf("find staged policy %s: %w", stagedName, listErr)
	}
	for _, candidate := range policies {
		if candidate.Name == stagedName {
			return reuse(candidate)
		}
	}
	return controller.ZonePolicy{}, fmt.Errorf("staged policy %s conflicted but was not found", stagedName)
}

// EnsurePoliciesForShard ensures the zone policies for a single new shard
// across all configured zone pairs. Called when a new shard overflows
// mid-operation.
func (zm *ZoneManager) EnsurePoliciesForShard(ctx context.Context, site, groupID string, ipv6 bool, shardIdx int) error {
	zm.opMu.Lock()
	defer zm.opMu.Unlock()

	zoneMap, err := zm.zoneMapForSite(site)
	if err != nil {
		return err
	}

	existingByID, err := zm.policiesByID(ctx, site)
	if err != nil {
		return fmt.Errorf("list policies for shard %d: %w", shardIdx, err)
	}

	firstCreate := true
	for _, pair := range zm.sitePairs(site) {
		if !pairCoversFamily(pair, ipv6) {
			continue
		}
		desired, err := zm.desiredPolicy(site, pair, zoneMap, ipv6, shardIdx, groupID)
		if err != nil {
			return err
		}
		created, err := zm.ensurePolicy(ctx, site, desired, existingByID, !firstCreate)
		if err != nil {
			return err
		}
		if created {
			firstCreate = false
		}
	}
	return nil
}

// needsUpdateZonePolicy reports whether current differs from desired in any
// setting the bouncer manages: name, enabled state, action, zones, IP version,
// description, connection states, logging, the source list, and the port and
// destination-IP filter lists.
func needsUpdateZonePolicy(current, desired controller.ZonePolicy) bool {
	return current.Name != desired.Name ||
		current.Enabled != desired.Enabled ||
		current.Action != desired.Action ||
		current.SrcZone != desired.SrcZone ||
		current.DstZone != desired.DstZone ||
		current.IPVersion != desired.IPVersion ||
		current.Description != desired.Description ||
		current.LoggingEnabled != desired.LoggingEnabled ||
		!sameConnectionStates(current.ConnectionStateFilter, desired.ConnectionStateFilter) ||
		!slices.Equal(current.TrafficMatchingListIDs, desired.TrafficMatchingListIDs) ||
		current.SrcPortTMLID != desired.SrcPortTMLID ||
		current.DstPortTMLID != desired.DstPortTMLID ||
		current.DstIPTMLID != desired.DstIPTMLID
}

func sameConnectionStates(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[string]int, len(a))
	for _, state := range a {
		counts[state]++
	}
	for _, state := range b {
		counts[state]--
		if counts[state] < 0 {
			return false
		}
	}
	return true
}

// lookupPolicyByName finds a zone policy by name for conflict recovery.
func (zm *ZoneManager) lookupPolicyByName(ctx context.Context, site, name string) (controller.ZonePolicy, bool, error) {
	return zm.lookupPolicy(ctx, site, func(p controller.ZonePolicy) bool { return p.Name == name })
}

// lookupPolicy finds the first zone policy that match accepts. It is used for
// conflict recovery and to confirm a 404 before recreating a policy, so it
// lists the controller afresh rather than reading the pass's listing.
func (zm *ZoneManager) lookupPolicy(ctx context.Context, site string, match func(controller.ZonePolicy) bool) (controller.ZonePolicy, bool, error) {
	policies, err := zm.ctrl.ListZonePolicies(controller.FreshListing(ctx), site)
	if err != nil {
		return controller.ZonePolicy{}, false, fmt.Errorf("list zone policies: %w", err)
	}
	for _, p := range policies {
		if match(p) {
			return p, true, nil
		}
	}
	return controller.ZonePolicy{}, false, nil
}
