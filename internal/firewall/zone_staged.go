package firewall

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
)

// isStagedPolicy reports whether p is a staged replacement copy owned by this
// bouncer: an inbound copy with one source list, or an egress copy with none
// and the shard list as its destination.
func (zm *ZoneManager) isStagedPolicy(p controller.ZonePolicy) bool {
	listed := len(p.TrafficMatchingListIDs) == 1 || (len(p.TrafficMatchingListIDs) == 0 && p.DstIPTMLID != "")
	return strings.HasPrefix(p.Name, stagedPolicyPrefix) && p.Action == "BLOCK" &&
		p.Description == zm.cfg.Description && listed
}

// cleanupStagedPolicies deletes the staged copies interrupted replacements
// left behind. A staged copy is the only block on its shard while its
// replacement is incomplete, so this runs only once every active shard has all
// the block policies the configuration calls for. Each copy is then redundant,
// also one staged for ports or a zone pair the configuration no longer has.
//
// The exception is a shard in draining, whose policies are no longer ensured
// but whose addresses may not have reached their new shard yet: its copy stays
// unless a policy under its own name covers the same traffic.
// existingByID is the site's current policy list and is kept up to date.
func (zm *ZoneManager) cleanupStagedPolicies(ctx context.Context, site string, draining map[string]bool,
	existingByID map[string]controller.ZonePolicy,
) error {
	var errs []error
	for _, staged := range existingByID {
		if !zm.isStagedPolicy(staged) {
			continue
		}
		covered := coveredByNamedPolicy(staged, existingByID)
		if !covered && draining[policyListID(staged)] {
			continue
		}
		if err := zm.deleteStagedPolicy(ctx, site, staged, existingByID); err != nil {
			errs = append(errs, err)
			continue
		}
		zm.log.Info().Str("policy", staged.Name).Str("site", site).Bool("replacement_complete", covered).
			Msg("deleted staged zone policy that is no longer needed")
	}
	return errors.Join(errs...)
}

// coveredByNamedPolicy reports whether a block policy other than a staged
// copy applies to the same group, zones, IP version and filters as staged. A
// policy with different filters is the one the staged copy is replacing.
func coveredByNamedPolicy(staged controller.ZonePolicy, existingByID map[string]controller.ZonePolicy) bool {
	for _, p := range existingByID {
		if p.ID == staged.ID || strings.HasPrefix(p.Name, stagedPolicyPrefix) || p.Action != "BLOCK" {
			continue
		}
		if slices.Equal(p.TrafficMatchingListIDs, staged.TrafficMatchingListIDs) &&
			p.SrcZone == staged.SrcZone && p.DstZone == staged.DstZone && p.IPVersion == staged.IPVersion &&
			p.SrcPortTMLID == staged.SrcPortTMLID && p.DstPortTMLID == staged.DstPortTMLID && p.DstIPTMLID == staged.DstIPTMLID {
			return true
		}
	}
	return false
}

// drainingGroupIDs returns the controller IDs of the shards of both families
// that are being merged away and still have their block policies. Those are
// deleted only after the addresses were written to another shard.
func drainingGroupIDs(v4Shards, v6Shards *ShardManager) map[string]bool {
	ids := make(map[string]bool)
	for _, sm := range []*ShardManager{v4Shards, v6Shards} {
		if sm == nil {
			continue
		}
		sm.mu.RLock()
		for _, s := range sm.fam.Shards {
			if s.State == ShardStateDraining && !s.onDrainedFired {
				ids[s.ID] = true
			}
		}
		sm.mu.RUnlock()
	}
	return ids
}
