package firewall

import (
	"context"
	"errors"
	"fmt"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"slices"
)

// SitePlan describes desired membership independently of shard rebalancing.
type SitePlan struct {
	Site, Mode                                    string
	Add, Remove, Create, Replace, Retire, Skipped []string
}

// Preview uses fresh controller listings and an isolated zone cache. It never
// loads infrastructure, applies a diff, writes to storage or invokes control.
func Preview(ctx context.Context, fw Manager, sites []string) ([]SitePlan, error) {
	m, ok := fw.(*managerImpl)
	if !ok || !m.cfg.DryRun {
		return nil, fmt.Errorf("preview requires a dry-run manager")
	}
	desired, err := m.loadDesiredBans()
	if err != nil {
		return nil, err
	}
	ctx, end := controller.BeginPass(ctx)
	defer end()
	var plans []SitePlan
	var errs []error
	for _, site := range sites {
		p := SitePlan{Site: site}
		if err := m.planSite(ctx, &p, desired); err != nil {
			p = SitePlan{Site: site, Mode: p.Mode, Skipped: []string{err.Error()}}
			errs = append(errs, fmt.Errorf("site %s: %w", site, err))
		}
		for _, list := range [][]string{p.Add, p.Remove, p.Create, p.Replace, p.Retire} {
			slices.Sort(list)
		}
		plans = append(plans, p)
	}
	return plans, errors.Join(errs...)
}

func (m *managerImpl) planSite(ctx context.Context, p *SitePlan, d desiredBans) error {
	site := p.Site
	mode, err := m.resolveMode(ctx, site)
	if err != nil {
		return err
	}
	p.Mode = mode
	if err := m.checkModeSupported(ctx, site, mode); err != nil {
		return err
	}
	var rules []controller.FirewallRule
	var policies []controller.ZonePolicy
	var zones map[string]string
	zm := NewZoneManager(m.cfg.ZoneCfg, m.namer, m.ctrl, m.store, m.log)
	zm.preview = true
	if mode == "zone" {
		if len(zm.sitePairs(site)) == 0 {
			return errNoZonePairs
		}
		if err := zm.Bootstrap(ctx, []string{site}); err != nil {
			return err
		}
		zones, err = zm.zoneMapForSite(site)
		if err != nil {
			return err
		}
		policies, err = m.ctrl.ListZonePolicies(ctx, site)
	} else {
		rules, err = m.ctrl.ListFirewallRules(ctx, site)
	}
	if err != nil {
		return err
	}
	expected := map[string]bool{}
	for _, v6 := range []bool{false, true} {
		want, capacity := d.v4, m.cfg.GroupCapacityV4
		if v6 {
			if !m.cfg.EnableIPv6 {
				p.Skipped = append(p.Skipped, fmt.Sprintf("IPv6 disabled (%d stored)", len(d.v6)))
				continue
			}
			want, capacity = d.v6, m.cfg.GroupCapacityV6
		}
		sm := NewShardManager(site, v6, capacity, m.namer, m.ctrl, m.store, m.log, 0, true, mode)
		api, err := sm.listAPIShardObjects(ctx)
		if err != nil {
			return err
		}
		candidates := map[string]struct{}{}
		sm.addAPICandidates(api, candidates)
		indices, err := sm.resolveShardIndices(candidates, map[int]struct{}{}, nil)
		if err != nil {
			return err
		}
		have := map[string]bool{}
		seenRemove := map[string]bool{}
		for _, idx := range indices {
			name, err := m.namer.GroupName(NameData{Site: site, Family: Family(v6), Index: idx})
			if err != nil {
				return err
			}
			if err := sm.validateObject(api, name); err != nil {
				return err
			}
			id, members := sm.apiShardMembers(api, name)
			s := sm.allocShard(idx)
			s.ID = id
			sm.fam.Shards = append(sm.fam.Shards, s)
			for _, ip := range members {
				if _, ok := want[ip]; !ok {
					if !seenRemove[ip] {
						seenRemove[ip] = true
						p.Remove = append(p.Remove, ip)
					}
					continue
				}
				if !have[ip] {
					s.IPs.Add(ip)
					sm.fam.ipOwner[ip] = idx
				}
				have[ip] = true
			}
		}
		for ip := range want {
			if !have[ip] {
				p.Add = append(p.Add, ip)
				sm.addIPLocked(ip)
			}
		}
		for _, s := range sm.fam.Shards {
			if s.IPs.Len() == 0 {
				continue
			}
			id := s.ID
			if id == "" {
				id = "planned:" + s.Name
			}
			if mode == "legacy" {
				cfg := m.cfg.LegacyCfg
				ruleset, index := cfg.RulesetV4, cfg.RuleIndexStartV4
				if v6 {
					ruleset, index = cfg.RulesetV6, cfg.RuleIndexStartV6
				}
				r, err := m.legacyMgr.desiredRule(site, Family(v6), ruleset, index, s.Index, id)
				if err != nil {
					return err
				}
				expected[r.Name] = true
				i := slices.IndexFunc(rules, func(current controller.FirewallRule) bool { return current.Name == r.Name })
				if i < 0 {
					p.Create = append(p.Create, r.Name)
					continue
				}
				if index, err = freeRuleIndex(r, index, rules[i].ID, slices.Values(rules)); err != nil {
					return fmt.Errorf("place legacy rule %s: %w", r.Name, err)
				}
				if legacyRuleNeedsUpdate(rules[i], id, index, ruleset, cfg) {
					p.Replace = append(p.Replace, r.Name)
				}
				continue
			}
			for _, pair := range zm.sitePairs(site) {
				if !pairCoversFamily(pair, v6) {
					continue
				}
				pol, err := zm.desiredPolicy(site, pair, zones, v6, s.Index, id)
				if err != nil {
					return err
				}
				expected[pol.Name] = true
				i := slices.IndexFunc(policies, func(current controller.ZonePolicy) bool { return current.Name == pol.Name })
				if i < 0 {
					p.Create = append(p.Create, pol.Name)
				} else if needsUpdateZonePolicy(policies[i], pol) {
					p.Replace = append(p.Replace, pol.Name)
				}
			}
		}
	}
	for _, pol := range policies {
		if !expected[pol.Name] && zm.ownsBlockPolicy(pol) {
			p.Retire = append(p.Retire, pol.Name)
		}
	}
	for _, r := range rules {
		owned, err := m.legacyMgr.ownsRule(site, r)
		if err != nil {
			return err
		}
		if !expected[r.Name] && owned && r.Action == m.cfg.LegacyCfg.BlockAction && (r.Ruleset == m.cfg.LegacyCfg.RulesetV4 || r.Ruleset == m.cfg.LegacyCfg.RulesetV6) && len(r.SrcFirewallGroupIDs) > 0 {
			p.Retire = append(p.Retire, r.Name)
		}
	}
	return nil
}
