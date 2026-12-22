package firewall

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/rs/zerolog"
)

// LegacyConfig holds configuration for WAN_IN / WANv6_IN legacy firewall mode.
type LegacyConfig struct {
	RuleIndexStartV4 int
	RuleIndexStartV6 int
	RulesetV4        string
	RulesetV6        string
	BlockAction      string // "drop" or "reject"
	LogDrops         bool
	Description      string
	APIWriteDelay    time.Duration
}

// LegacyManager manages legacy WAN_IN drop rules pointing at managed groups.
type LegacyManager struct {
	// opMu serializes rule operations: the full repair and the provisioning of
	// a newly activated shard both create missing rules and must not race.
	opMu  sync.Mutex
	cfg   LegacyConfig
	namer *Namer
	ctrl  controller.Controller
	store storage.Store
	log   zerolog.Logger
}

// NewLegacyManager constructs a LegacyManager.
func NewLegacyManager(cfg LegacyConfig, namer *Namer, ctrl controller.Controller, store storage.Store, log zerolog.Logger) *LegacyManager {
	return &LegacyManager{cfg: cfg, namer: namer, ctrl: controller.WithListingPasses(ctrl), store: store, log: log}
}

// EnsureRules idempotently creates drop rules for each group shard.
// If the rule already exists (from bbolt policy cache), it verifies and updates it.
// After ensuring active shards, it sweeps for orphaned rules with the managed
// description and ownership evidence from the cache or static name prefix.
// This catches rules left by removed shards, mode switches, or a wiped bbolt.
func (lm *LegacyManager) EnsureRules(ctx context.Context, site string, v4Shards, v6Shards *ShardManager) error {
	lm.opMu.Lock()
	defer lm.opMu.Unlock()

	// Fetch ALL existing rules once for all families (avoids one GET per family).
	existingRules, err := lm.ctrl.ListFirewallRules(ctx, site)
	if err != nil {
		return err
	}
	existingByID := make(map[string]controller.FirewallRule, len(existingRules))
	for _, r := range existingRules {
		existingByID[r.ID] = r
	}

	// Build the set of rule names expected by the current config before ensuring,
	// so the orphan sweep below can compare against a stable snapshot.
	expectedRuleNames := make(map[string]bool)
	for _, entry := range []struct {
		sm   *ShardManager
		ipv6 bool
	}{{v4Shards, false}, {v6Shards, true}} {
		if entry.sm == nil {
			continue
		}
		for _, ref := range entry.sm.OwnedRefs() {
			name, nameErr := lm.namer.RuleName(NameData{Family: Family(entry.ipv6), Index: ref.Index, Site: site})
			if nameErr == nil {
				expectedRuleNames[name] = true
			}
		}
	}

	// One shard the controller refuses must not leave every later shard
	// without a rule, so failures are collected and the rest carry on.
	failed := lm.ensureRulesForFamily(ctx, site, false, existingByID, v4Shards)
	if v6Shards != nil {
		failed = append(failed, lm.ensureRulesForFamily(ctx, site, true, existingByID, v6Shards)...)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if len(failed) > 0 {
		return provisionFailure(failed)
	}
	deleted := map[string]string{}
	// API-level orphan sweep: delete owned pre-existing rules that are no longer
	// for an active shard. Uses existingRules (the snapshot
	// taken before any creates above) so newly-created rules are never swept.
	// Guards: description, action, ruleset, and non-empty source group must all
	// match what the bouncer creates — a rule the bouncer couldn't have made is
	// never touched even if its description coincidentally matches.
	for _, r := range existingRules {
		owned, err := lm.ownsRule(site, r)
		if err != nil {
			return err
		}
		if !owned {
			continue
		}
		if r.Action != lm.cfg.BlockAction {
			continue // the bouncer only creates rules with the configured block action
		}
		if r.Ruleset != lm.cfg.RulesetV4 && r.Ruleset != lm.cfg.RulesetV6 {
			continue // the bouncer only creates rules in the configured rulesets
		}
		if len(r.SrcFirewallGroupIDs) == 0 {
			continue // every bouncer rule has exactly one source group
		}
		// The snapshot holds the old name of a rule renamed back above.
		if expectedRuleNames[r.Name] || expectedRuleNames[existingByID[r.ID].Name] {
			continue
		}
		if delErr := lm.ctrl.DeleteFirewallRule(ctx, site, r.ID); delErr != nil {
			failed = append(failed, fmt.Errorf("delete orphaned rule %s: %w", r.Name, delErr))
			lm.log.Warn().Err(delErr).Str("rule", r.Name).Str("site", site).
				Msg("failed to delete API-orphaned legacy rule")
			continue
		} else {
			lm.log.Info().Str("rule", r.Name).Str("site", site).
				Msg("deleted API-orphaned legacy rule (matches managed description, not in current config)")
		}
		deleted[r.ID] = r.Name
	}
	if len(deleted) > 0 {
		remaining, err := lm.ctrl.ListFirewallRules(controller.FreshListing(ctx), site)
		if err != nil {
			return errors.Join(append(failed, err)...)
		}
		for _, r := range remaining {
			if name, ok := deleted[r.ID]; ok {
				failed = append(failed, fmt.Errorf("orphaned rule %s still present", name))
				delete(deleted, r.ID)
			}
		}
		for _, name := range deleted {
			if err := deleteCachedPolicy(lm.store, site, name); err != nil {
				failed = append(failed, fmt.Errorf("remove orphaned rule %s from cache: %w", name, err))
			}
		}
	}
	return errors.Join(failed...)
}

// ownsRule reports whether the orphan sweep may treat r as the bouncer's own.
// A rule with the managed description is owned when it carries the managed
// name prefix or is cached by ID. The classic API does not store
// descriptions, so an empty one proves nothing: such a rule is owned only when
// the cache holds its exact ID. Without the cache it is left alone.
func (lm *LegacyManager) ownsRule(site string, r controller.FirewallRule) (bool, error) {
	switch r.Description {
	case lm.cfg.Description:
		if prefix := lm.namer.RulePrefix(); prefix != "" && strings.HasPrefix(r.Name, prefix) {
			return true, nil
		}
	case "":
	default:
		return false, nil
	}
	cached, err := getCachedPolicy(lm.store, site, r.Name)
	if err != nil {
		return false, fmt.Errorf("check rule ownership %s: %w", r.Name, err)
	}
	return cached != nil && cached.UnifiID == r.ID && cached.Site == site && cached.Mode == "legacy", nil
}

// ensureRulesForFamily ensures the drop rule of every active shard in one
// family. It returns one error per shard that failed; those shards are marked
// so the next sync retries them.
func (lm *LegacyManager) ensureRulesForFamily(ctx context.Context, site string, ipv6 bool, existingByID map[string]controller.FirewallRule, sm *ShardManager) []error {
	family := Family(ipv6)
	ruleset := lm.cfg.RulesetV4
	indexStart := lm.cfg.RuleIndexStartV4
	if ipv6 {
		ruleset = lm.cfg.RulesetV6
		indexStart = lm.cfg.RuleIndexStartV6
	}

	var failed []error
	firstCreate := true
	for _, ref := range sm.GroupRefs() {
		if ctx.Err() != nil {
			return failed
		}
		desired, err := lm.desiredRule(site, family, ruleset, indexStart, ref.Index, ref.ID)
		created := false
		if err == nil {
			created, err = lm.ensureRule(ctx, site, desired, indexStart, existingByID, !firstCreate)
		}
		if err != nil {
			sm.MarkUnprovisioned(ref.Index)
			failed = append(failed, &shardError{family: family, index: ref.Index, err: err})
			continue
		}
		if created {
			firstCreate = false
		}
	}
	return failed
}

// desiredRule renders the rule the bouncer maintains for one shard.
func (lm *LegacyManager) desiredRule(site, family, ruleset string, indexStart, shardIdx int, groupID string) (controller.FirewallRule, error) {
	name, err := lm.namer.RuleName(NameData{Family: family, Index: shardIdx, Site: site})
	if err != nil {
		return controller.FirewallRule{}, err
	}
	return controller.FirewallRule{
		Name:                name,
		Enabled:             true,
		RuleIndex:           indexStart + shardIdx,
		Action:              lm.cfg.BlockAction,
		Ruleset:             ruleset,
		Description:         lm.cfg.Description,
		Logging:             lm.cfg.LogDrops,
		Protocol:            "all",
		SrcFirewallGroupIDs: []string{groupID},
	}, nil
}

// ensureRule makes the controller hold desired: it adopts a rule with the same
// name, repairs one whose name, settings or source group drifted, and otherwise
// creates it. When another rule holds the index of desired, freeRuleIndex picks
// the one to use, given indexStart, the family's start value. existingByID is
// the site's current rule list and is kept up to date. delay pauses before a
// create. It reports whether a rule was created.
func (lm *LegacyManager) ensureRule(ctx context.Context, site string, desired controller.FirewallRule, indexStart int,
	existingByID map[string]controller.FirewallRule, delay bool,
) (bool, error) {
	name := desired.Name
	id, err := lm.resolveRuleID(site, desired, existingByID)
	if err != nil {
		return false, err
	}
	index, err := freeRuleIndex(desired, indexStart, id, maps.Values(existingByID))
	if err != nil {
		return false, fmt.Errorf("place legacy rule %s: %w", name, err)
	}
	if index != desired.RuleIndex && (id == "" || existingByID[id].RuleIndex != index) {
		lm.log.Warn().Str("rule", name).Str("site", site).Int("wanted_index", desired.RuleIndex).Int("index", index).
			Msg("another firewall rule holds the index of a legacy rule; using a free one")
	}
	desired.RuleIndex = index
	if id != "" {
		return false, lm.repairRule(ctx, site, existingByID[id], desired, existingByID)
	}

	if delay && lm.cfg.APIWriteDelay > 0 {
		select {
		case <-time.After(lm.cfg.APIWriteDelay):
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	created, err := lm.ctrl.CreateFirewallRule(ctx, site, desired)
	if err != nil {
		var conflict *controller.ErrConflict
		if !errors.As(err, &conflict) {
			return false, fmt.Errorf("create legacy rule %s: %w", name, err)
		}
		recovered, found, lookupErr := lm.lookupRuleByName(ctx, site, name)
		if lookupErr != nil || !found {
			return false, fmt.Errorf("create legacy rule %s: %w", name, err)
		}
		if err := lm.checkRuleDescription(recovered); err != nil {
			return false, err
		}
		lm.log.Warn().Str("rule", name).Str("id", recovered.ID).
			Msg("legacy rule already exists (conflict); recovering it")
		if err := setCachedPolicy(lm.store, site, name, storage.PolicyRecord{UnifiID: recovered.ID, Site: site, Mode: "legacy"}); err != nil {
			return false, fmt.Errorf("cache recovered rule %s: %w", name, err)
		}
		return false, lm.repairRule(ctx, site, recovered, desired, existingByID)
	}
	existingByID[created.ID] = created
	if err := setCachedPolicy(lm.store, site, name, storage.PolicyRecord{UnifiID: created.ID, Site: site, Mode: "legacy"}); err != nil {
		lm.log.Warn().Err(err).Str("rule", name).Msg("failed to cache rule in bbolt")
	}
	lm.log.Info().Str("name", name).Str("id", created.ID).Int("index", desired.RuleIndex).Msg("created legacy firewall rule")
	return true, nil
}

// ruleIndexBands are the rule indexes UniFi accepts: those evaluated before its
// predefined rules and those evaluated after them, with four digits on older
// releases and five on newer ones.
var ruleIndexBands = [][2]int{{2000, 2999}, {4000, 4999}, {20000, 29999}, {40000, 49999}}

// shardIndexSpan is how many indexes from a family's start value are left to
// its shards when freeRuleIndex has to look above them.
const shardIndexSpan = 500

// freeRuleIndex returns the index for desired, which is known to the controller
// as id or, with an empty id, not yet created. UniFi refuses two rules with one
// index in a ruleset, so when another rule in rules holds desired.RuleIndex,
// the result is the nearest free index below indexStart, the start value of the
// shard rules. Shards never want an index there, and the block still precedes
// every rule it was meant to precede. Only when nothing below is free, as with
// a start value at the bottom of its band, does it look above the shards. The
// result depends only on the listed rules, so repeated passes agree on it.
func freeRuleIndex(desired controller.FirewallRule, indexStart int, id string, rules iter.Seq[controller.FirewallRule]) (int, error) {
	taken := make(map[int]bool)
	for r := range rules {
		if r.Ruleset == desired.Ruleset && r.ID != id {
			taken[r.RuleIndex] = true
		}
	}
	if !taken[desired.RuleIndex] {
		return desired.RuleIndex, nil
	}
	low, high := ruleIndexBand(indexStart)
	for index := indexStart - 1; index >= low; index-- {
		if !taken[index] {
			return index, nil
		}
	}
	for index := max(indexStart+shardIndexSpan, desired.RuleIndex+1); index <= high; index++ {
		if !taken[index] {
			return index, nil
		}
	}
	return 0, fmt.Errorf("rule index %d in %s is held by another rule and no other index is free", desired.RuleIndex, desired.Ruleset)
}

// ruleIndexBand returns the first and last index of the band that holds index.
// The settings accept start values outside every band; those get the range the
// settings accept.
func ruleIndexBand(index int) (low, high int) {
	for _, band := range ruleIndexBands {
		if index >= band[0] && index <= band[1] {
			return band[0], band[1]
		}
	}
	return 1, 99999
}

// checkRuleDescription returns an error when r, which has the name of one of
// the bouncer's rules but no record, belongs to someone else. The classic API
// does not store descriptions, so an empty one is the bouncer's own rule; only
// a different description is foreign.
func (lm *LegacyManager) checkRuleDescription(r controller.FirewallRule) error {
	if r.Description != "" && r.Description != lm.cfg.Description {
		return fmt.Errorf("rule %s exists with a different description", r.Name)
	}
	return nil
}

// ownsRecordedRule reports whether r, the rule recorded as name, is still the
// bouncer's: it has that name, or was only renamed in the UniFi UI and still
// has a block action, the managed or no description (the classic API does not
// store descriptions), and one of groupIDs as its only source.
func (lm *LegacyManager) ownsRecordedRule(r controller.FirewallRule, name string, groupIDs map[string]struct{}) bool {
	if r.Name == name {
		return true
	}
	if (r.Action != "drop" && r.Action != "reject") || (r.Description != "" && r.Description != lm.cfg.Description) ||
		len(r.SrcFirewallGroupIDs) != 1 || r.SrcFirewallGroupIDs[0] == "" {
		return false
	}
	_, own := groupIDs[r.SrcFirewallGroupIDs[0]]
	return own
}

// resolveRuleID returns the ID of the listed rule that is desired, preferring
// the cached ID and adopting an uncached rule with its name. A rule renamed in
// the UniFi UI is still the bouncer's own when ownsRecordedRule accepts it; any
// other rule under the cached ID is left alone and its record is dropped, so
// that nothing deletes it by that record. It returns "" when no such rule is
// listed.
func (lm *LegacyManager) resolveRuleID(site string, desired controller.FirewallRule,
	existingByID map[string]controller.FirewallRule,
) (string, error) {
	name := desired.Name
	cached, err := getCachedPolicy(lm.store, site, name)
	if err != nil {
		return "", fmt.Errorf("lookup policy %s: %w", name, err)
	}
	var renamed controller.FirewallRule
	if cached != nil {
		if r, ok := existingByID[cached.UnifiID]; ok && r.ID != "" {
			if r.Name == name {
				return r.ID, nil
			}
			renamed = r
		}
	}
	for _, candidate := range existingByID {
		if candidate.Name != name {
			continue
		}
		if err := lm.checkRuleDescription(candidate); err != nil {
			return "", err
		}
		if err := setCachedPolicy(lm.store, site, name, storage.PolicyRecord{UnifiID: candidate.ID, Site: site, Mode: "legacy"}); err != nil {
			return "", fmt.Errorf("cache existing rule %s: %w", name, err)
		}
		return candidate.ID, nil
	}
	if renamed.ID == "" {
		return "", nil
	}
	if cached.Mode != "legacy" || !lm.ownsRecordedRule(renamed, name, map[string]struct{}{desired.SrcFirewallGroupIDs[0]: {}}) {
		lm.log.Warn().Str("rule", name).Str("id", renamed.ID).Str("current_name", renamed.Name).Str("site", site).
			Msg("legacy rule was renamed and changed outside the bouncer; creating a new one")
		if err := deleteCachedPolicy(lm.store, site, name); err != nil {
			return "", fmt.Errorf("drop the record of rule %s: %w", name, err)
		}
		return "", nil
	}
	lm.log.Warn().Str("rule", name).Str("id", renamed.ID).Str("current_name", renamed.Name).Str("site", site).
		Msg("legacy rule was renamed outside the bouncer; restoring its name")
	return renamed.ID, nil
}

// repairRule updates current to desired's name and settings when any of them
// drifted.
func (lm *LegacyManager) repairRule(ctx context.Context, site string, current, desired controller.FirewallRule,
	existingByID map[string]controller.FirewallRule,
) error {
	existingByID[current.ID] = current
	if current.Name == desired.Name && !legacyRuleNeedsUpdate(current, desired.SrcFirewallGroupIDs[0], desired.RuleIndex, desired.Ruleset, lm.cfg) {
		return nil
	}
	updated := current
	updated.Name = desired.Name
	updated.Enabled = desired.Enabled
	updated.RuleIndex = desired.RuleIndex
	updated.Action = desired.Action
	updated.Ruleset = desired.Ruleset
	updated.Description = desired.Description
	updated.Logging = desired.Logging
	updated.Protocol = desired.Protocol
	updated.SrcFirewallGroupIDs = desired.SrcFirewallGroupIDs
	if err := lm.ctrl.UpdateFirewallRule(ctx, site, updated); err != nil {
		return fmt.Errorf("update legacy rule %s: %w", desired.Name, err)
	}
	lm.log.Info().Str("rule", desired.Name).Msg("repaired legacy firewall rule settings")
	existingByID[updated.ID] = updated
	return nil
}

func legacyRuleNeedsUpdate(rule controller.FirewallRule, groupID string, index int, ruleset string, cfg LegacyConfig) bool {
	return !rule.Enabled || rule.RuleIndex != index || rule.Action != cfg.BlockAction ||
		// The classic API does not store descriptions; an empty one is not drift.
		rule.Ruleset != ruleset || (rule.Description != "" && rule.Description != cfg.Description) ||
		rule.Logging != cfg.LogDrops || rule.Protocol != "all" ||
		len(rule.SrcFirewallGroupIDs) != 1 || rule.SrcFirewallGroupIDs[0] != groupID
}

// EnsureRuleForShard creates the firewall rule for a single new shard if it doesn't already exist.
// Called when a new shard overflows mid-operation.
func (lm *LegacyManager) EnsureRuleForShard(ctx context.Context, site, groupID string, ipv6 bool, shardIdx int) error {
	lm.opMu.Lock()
	defer lm.opMu.Unlock()

	family := Family(ipv6)
	ruleset := lm.cfg.RulesetV4
	indexStart := lm.cfg.RuleIndexStartV4
	if ipv6 {
		ruleset = lm.cfg.RulesetV6
		indexStart = lm.cfg.RuleIndexStartV6
	}

	desired, err := lm.desiredRule(site, family, ruleset, indexStart, shardIdx, groupID)
	if err != nil {
		return err
	}
	rules, err := lm.ctrl.ListFirewallRules(ctx, site)
	if err != nil {
		return fmt.Errorf("list firewall rules: %w", err)
	}
	existingByID := make(map[string]controller.FirewallRule, len(rules))
	for _, r := range rules {
		existingByID[r.ID] = r
	}
	_, err = lm.ensureRule(ctx, site, desired, indexStart, existingByID, false)
	return err
}

// DeleteRuleForShard deletes the firewall rule of the shard whose group,
// groupID, is about to be deleted by a prune or drain. A recorded rule that has
// become the user's (see ownsRecordedRule) is kept and only its record is
// dropped. Besides the recorded rule it deletes any other rule of the
// bouncer's that still uses the group (see deleteGroupRules), since the
// controller refuses to delete a group a rule references.
func (lm *LegacyManager) DeleteRuleForShard(ctx context.Context, site, groupID string, ipv6 bool, shardIdx int) error {
	lm.opMu.Lock()
	defer lm.opMu.Unlock()

	family := Family(ipv6)

	ruleName, err := lm.namer.RuleName(NameData{Family: family, Index: shardIdx, Site: site})
	if err != nil {
		return err
	}

	existing, lookupErr := getCachedPolicy(lm.store, site, ruleName)
	if lookupErr != nil {
		return fmt.Errorf("lookup policy %s: %w", ruleName, lookupErr)
	}

	recorded := existing != nil && existing.UnifiID != ""
	if !recorded && groupID == "" {
		return nil
	}
	rules, err := lm.ctrl.ListFirewallRules(controller.FreshListing(ctx), site)
	if err != nil {
		return fmt.Errorf("list firewall rules: %w", err)
	}

	deletedID := ""
	if recorded {
		deleted, err := lm.deleteRecordedRule(ctx, site, ruleName, existing.UnifiID, rules, map[string]struct{}{groupID: {}})
		if err != nil {
			return err
		}
		if err := deleteCachedPolicy(lm.store, site, ruleName); err != nil {
			lm.log.Warn().Err(err).Str("rule", ruleName).Msg("failed to delete policy from bbolt")
		}
		if deleted {
			lm.log.Info().Str("name", ruleName).Msg("deleted legacy firewall rule for pruned shard")
			deletedID = existing.UnifiID
		}
	}
	if groupID == "" {
		return nil
	}
	return lm.deleteGroupRules(ctx, site, rules, map[string]bool{groupID: true}, deletedID, false)
}

// deleteRecordedRule deletes the rule the database records as name with the
// given ID, provided rules, a listing taken for this delete, still shows it as
// the bouncer's. It reports false, having deleted nothing, when the rule is
// gone or has become the user's; the caller drops the record either way.
func (lm *LegacyManager) deleteRecordedRule(ctx context.Context, site, name, id string,
	rules []controller.FirewallRule, groupIDs map[string]struct{},
) (bool, error) {
	i := slices.IndexFunc(rules, func(r controller.FirewallRule) bool { return r.ID == id })
	if i < 0 {
		return false, nil
	}
	if !lm.ownsRecordedRule(rules[i], name, groupIDs) {
		lm.log.Warn().Str("rule", name).Str("id", id).Str("current_name", rules[i].Name).Str("site", site).
			Msg("legacy rule was renamed and changed outside the bouncer; keeping it")
		return false, nil
	}
	if err := lm.ctrl.DeleteFirewallRule(ctx, site, id); err != nil {
		var missing *controller.ErrNotFound
		if !errors.As(err, &missing) {
			return false, fmt.Errorf("delete legacy rule %s: %w", name, err)
		}
	}
	return true, nil
}

// DeleteGroupRules deletes the bouncer's rules that use one of groupIDs, the
// groups a drain is about to delete. With dryRun it only logs them.
func (lm *LegacyManager) DeleteGroupRules(ctx context.Context, site string, groupIDs map[string]bool, dryRun bool) error {
	lm.opMu.Lock()
	defer lm.opMu.Unlock()
	rules, err := lm.ctrl.ListFirewallRules(controller.FreshListing(ctx), site)
	if err != nil {
		return fmt.Errorf("list firewall rules: %w", err)
	}
	return lm.deleteGroupRules(ctx, site, rules, groupIDs, "", dryRun)
}

// deleteGroupRules deletes every rule of the bouncer's in rules, a fresh
// listing, whose source group is one of groupIDs, other than skipID, which was
// just deleted. The orphan sweep in EnsureRules leaves alone a rule whose
// action or ruleset differs from the current settings, so after
// FIREWALL_BLOCK_ACTION or LEGACY_RULESET_* has changed, a rule the database
// has no record of can outlive its shard and keep the controller from deleting
// the group. Such a rule is the bouncer's when its only source group is one the
// bouncer is deleting, its action is one the bouncer creates, and it has the
// managed name prefix with the managed description or none (the classic API
// does not store descriptions), or a database record. The caller holds opMu.
func (lm *LegacyManager) deleteGroupRules(ctx context.Context, site string, rules []controller.FirewallRule,
	groupIDs map[string]bool, skipID string, dryRun bool,
) error {
	var errs []error
	for _, r := range rules {
		if r.ID == skipID || len(r.SrcFirewallGroupIDs) != 1 || !groupIDs[r.SrcFirewallGroupIDs[0]] ||
			(r.Action != "drop" && r.Action != "reject") {
			continue
		}
		owned, err := lm.ownsGroupRule(site, r)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !owned {
			continue
		}
		rec, err := getCachedPolicy(lm.store, site, r.Name)
		if err != nil {
			errs = append(errs, fmt.Errorf("lookup policy %s: %w", r.Name, err))
			continue
		}
		recorded := rec != nil && rec.UnifiID == r.ID
		if dryRun {
			// A drain preview lists recorded rules already.
			if !recorded {
				lm.log.Info().Str("site", site).Str("rule", r.Name).Str("group_id", r.SrcFirewallGroupIDs[0]).
					Msg("[DRY-RUN] would delete legacy rule referencing a deleted shard group")
			}
			continue
		}
		if err := lm.ctrl.DeleteFirewallRule(ctx, site, r.ID); err != nil {
			errs = append(errs, fmt.Errorf("delete legacy rule %s: %w", r.Name, err))
			continue
		}
		lm.log.Info().Str("site", site).Str("rule", r.Name).Str("rule_id", r.ID).Str("group_id", r.SrcFirewallGroupIDs[0]).
			Str("action", r.Action).Str("ruleset", r.Ruleset).
			Msg("deleted legacy rule referencing a deleted shard group")
		if recorded {
			if err := deleteCachedPolicy(lm.store, site, r.Name); err != nil {
				errs = append(errs, fmt.Errorf("remove legacy rule %s from storage: %w", r.Name, err))
			}
		}
	}
	return errors.Join(errs...)
}

// ownsGroupRule reports whether r is the bouncer's by name and description or
// by its database record. Unlike ownsRule, an empty description with the
// managed name prefix suffices, because the caller has already matched the
// rule's source group to a group the bouncer manages.
func (lm *LegacyManager) ownsGroupRule(site string, r controller.FirewallRule) (bool, error) {
	if r.Description == "" {
		if prefix := lm.namer.RulePrefix(); prefix != "" && strings.HasPrefix(r.Name, prefix) {
			return true, nil
		}
	}
	return lm.ownsRule(site, r)
}

// DeleteRules removes the recorded legacy rules of a site, whose shard groups
// are groupIDs. A rule that has become the user's (see ownsRecordedRule) is
// kept and only its record is dropped.
func (lm *LegacyManager) DeleteRules(ctx context.Context, site string, groupIDs map[string]struct{}) error {
	lm.opMu.Lock()
	defer lm.opMu.Unlock()

	policies, err := lm.store.ListPolicies()
	if err != nil {
		return err
	}
	maps.DeleteFunc(policies, func(_ string, rec storage.PolicyRecord) bool {
		return rec.Site != site || rec.Mode != "legacy"
	})
	if len(policies) == 0 {
		return nil
	}
	rules, err := lm.ctrl.ListFirewallRules(controller.FreshListing(ctx), site)
	if err != nil {
		return fmt.Errorf("list firewall rules: %w", err)
	}
	var errs []error
	for key, rec := range policies {
		name := cacheName(key)
		if _, err := lm.deleteRecordedRule(ctx, site, name, rec.UnifiID, rules, groupIDs); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := lm.store.DeletePolicy(key); err != nil {
			errs = append(errs, fmt.Errorf("remove legacy rule %s from storage: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// lookupRuleByName finds a firewall rule by name. It is used for conflict
// recovery: when a create reports the rule already exists, the bouncer adopts
// it instead of creating another. The rule is not in the listing the conflict
// was decided on, so the controller is listed afresh.
func (lm *LegacyManager) lookupRuleByName(ctx context.Context, site, name string) (controller.FirewallRule, bool, error) {
	rules, err := lm.ctrl.ListFirewallRules(controller.FreshListing(ctx), site)
	if err != nil {
		return controller.FirewallRule{}, false, fmt.Errorf("list firewall rules: %w", err)
	}
	for _, r := range rules {
		if r.Name == name {
			return r, true, nil
		}
	}
	return controller.FirewallRule{}, false, nil
}
