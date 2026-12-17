package config

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"text/template"
	"unicode/utf8"
)

// NameData holds the variables available in the object name templates.
type NameData struct {
	Family  string // "v4" or "v6"
	Index   int    // shard number (0, 1, 2...)
	Site    string // UniFi site name
	SrcZone string // source zone name (zone mode only)
	DstZone string // destination zone name (zone mode only)
}

// maxLegacyGroupName is the longest firewall group name the classic API
// accepts; a longer one is refused with api.err.InvalidPayload.
const maxLegacyGroupName = 64

// legacyGroupNameTooLong checks that GROUP_NAME_TEMPLATE renders a name the
// classic API accepts for the first shard of each family on each site. It
// returns a message naming the first name that is too long, or "" when every
// name fits, and an error when the template cannot be rendered. A name that
// only grows past the limit at a higher index is refused when that shard is
// created, which shard_create_failed reports.
func legacyGroupNameTooLong(tmpl string, sites []string) (string, error) {
	t, err := template.New("GROUP_NAME_TEMPLATE").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", fmt.Errorf("GROUP_NAME_TEMPLATE is invalid Go template: %w", err)
	}
	for _, site := range sites {
		for _, family := range []string{"v4", "v6"} {
			var buf bytes.Buffer
			if err := t.Execute(&buf, NameData{Family: family, Index: 0, Site: site}); err != nil {
				return "", fmt.Errorf("GROUP_NAME_TEMPLATE cannot be rendered: %w", err)
			}
			if n := utf8.RuneCount(buf.Bytes()); n > maxLegacyGroupName {
				return fmt.Sprintf("GROUP_NAME_TEMPLATE renders %q (%d characters) for site %q; legacy firewall groups are limited to %d characters",
					buf.String(), n, site, maxLegacyGroupName), nil
			}
		}
	}
	return "", nil
}

// validateNameTemplate parses tmpl and renders it for two shards. Parsing
// alone accepted templates that fail on every render ({{.Foo}}) and ones
// without {{.Index}}, which give every shard the same name so the second
// shard can never be created.
func validateNameTemplate(name, tmpl string) error {
	t, err := template.New(name).Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return fmt.Errorf("%s is invalid Go template: %w", name, err)
	}
	var names [2]string
	for i := range names {
		var buf bytes.Buffer
		data := NameData{Family: "v4", Index: i, Site: "default", SrcZone: "External", DstZone: "Internal"}
		if err := t.Execute(&buf, data); err != nil {
			return fmt.Errorf("%s cannot be rendered: %w", name, err)
		}
		names[i] = buf.String()
	}
	if names[0] == "" {
		return fmt.Errorf("%s renders an empty name", name)
	}
	if names[0] == names[1] {
		return fmt.Errorf("%s must include {{.Index}} so each shard gets its own name", name)
	}
	return nil
}

// validateRenderedNames tests both initial shard indices across the effective
// combinations, including overrides supplied for auto-discovered sites.
func (c *Config) validateRenderedNames() error {
	sites := c.UnifiSites
	if c.UnifiSitesAuto {
		pairs, err := c.ManagedZonePairs()
		if err != nil && c.FirewallMode != "legacy" {
			return err
		}
		sites = append(PairSites(pairs), "")
	}
	return c.ValidateSiteNames(sites)
}

// ValidateSiteNames checks templates against the final discovery result.
func (c *Config) ValidateSiteNames(sites []string) error {
	var pairs []ZonePair
	var err error
	if c.FirewallMode != "legacy" {
		pairs, err = c.ManagedZonePairs()
		if err != nil {
			return err
		}
	}
	families := []string{"v4"}
	if c.FirewallEnableIPv6 {
		families = append(families, "v6")
	}
	for _, setting := range []struct{ key, value string }{
		{"GROUP_NAME_TEMPLATE", c.GroupNameTemplate}, {"RULE_NAME_TEMPLATE", c.RuleNameTemplate}, {"POLICY_NAME_TEMPLATE", c.PolicyNameTemplate},
	} {
		if setting.key == "RULE_NAME_TEMPLATE" && c.FirewallMode == "zone" {
			continue
		}
		t, err := template.New(setting.key).Parse(setting.value)
		if err != nil {
			return err
		}
		prefix, _, _ := strings.Cut(setting.value, "{{")
		for _, site := range sites {
			targets := []ZonePair{{}}
			if setting.key == "POLICY_NAME_TEMPLATE" {
				targets = PairsForSite(pairs, site)
			}
			seen := map[string]string{}
			for _, p := range targets {
				for _, family := range families {
					if !coversFamily(p, family == "v6") {
						continue
					}
					for i := range 2 {
						d := NameData{Family: family, Index: i, Site: site, SrcZone: p.Src, DstZone: p.Dst}
						var buf bytes.Buffer
						if err := t.Execute(&buf, d); err != nil {
							return err
						}
						name := buf.String()
						if p.Egress {
							name = prefix + "egress-" + strings.TrimPrefix(name, prefix)
						}
						desc := fmt.Sprintf("%s -> %s egress=%t %s shard %d", p.Src, p.Dst, p.Egress, family, i)
						if prev, dup := seen[name]; dup || name == "" {
							return fmt.Errorf("%s on site %s renders %q for %s and %s", setting.key, site, name, prev, desc)
						}
						seen[name] = desc
					}
				}
			}
		}
	}
	return nil
}

func coversFamily(p ZonePair, v6 bool) bool {
	for _, ip := range p.DstIPs {
		host, _, _ := strings.Cut(ip, "/")
		a, err := netip.ParseAddr(host)
		if err == nil && a.Is6() == v6 {
			return true
		}
	}
	return len(p.DstIPs) == 0
}
