package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
)

// portTMLIDs holds TML IDs for a single zone pair (port filters and dst IP filter).
type portTMLIDs struct {
	SrcTMLID     string // empty if no src port filter configured
	DstTMLID     string // empty if no dst port filter configured
	DstIPv4TMLID string // empty if no IPv4 destination IPs configured
	DstIPv6TMLID string // empty if no IPv6 destination IPs configured
}

// Name prefixes of the per-pair filter lists. A list is named prefix+"<src>-<dst>".
const (
	filterSrcPortsPrefix = "crowdsec-ports-src-"
	filterDstPortsPrefix = "crowdsec-ports-dst-"
	filterDstIPsV4Prefix = "crowdsec-dstips-v4-"
	filterDstIPsV6Prefix = "crowdsec-dstips-v6-"
)

// filterTMLName names a filter list of pair. An egress pair's lists carry
// egressMarker, so an inbound and an egress pair over the same zones can
// filter different ports.
func filterTMLName(prefix string, pair config.ZonePair) string {
	if pair.Egress {
		return prefix + egressMarker + pair.Src + "-" + pair.Dst
	}
	return prefix + pair.Src + "-" + pair.Dst
}

// filterKey indexes a site's filter list IDs by pair.
func filterKey(pair config.ZonePair) string {
	if pair.Egress {
		return egressMarker + pair.Src + ":" + pair.Dst
	}
	return pair.Src + ":" + pair.Dst
}

// isFilterTMLName reports whether name belongs to a per-pair filter list,
// including its content-versioned variants.
func isFilterTMLName(name string) bool {
	for _, prefix := range []string{filterSrcPortsPrefix, filterDstPortsPrefix, filterDstIPsV4Prefix, filterDstIPsV6Prefix} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ensurePortTMLs creates or reuses port TMLs and dst IP TMLs for all zone pairs
// that have port or IP filters configured. Returns a map of "SrcName:DstName" -> portTMLIDs.
func (zm *ZoneManager) ensurePortTMLs(ctx context.Context, site string, pairs []config.ZonePair) (map[string]portTMLIDs, error) {
	result := make(map[string]portTMLIDs)

	// Check whether any pair needs TMLs of any kind.
	needsTMLs := false
	for _, pair := range pairs {
		if len(pair.SrcPorts) > 0 || len(pair.DstPorts) > 0 || len(pair.DstIPs) > 0 {
			needsTMLs = true
			break
		}
	}
	if !needsTMLs {
		return result, nil
	}

	// Fetch existing TMLs once for idempotency.
	existing, err := zm.ctrl.ListTrafficMatchingLists(ctx, site)
	if err != nil {
		return nil, fmt.Errorf("list TMLs: %w", err)
	}
	existingByName := make(map[string]controller.TrafficMatchingList, len(existing))
	for _, t := range existing {
		if _, dup := existingByName[t.Name]; isFilterTMLName(t.Name) && (dup || t.ID == "") {
			return nil, fmt.Errorf("ambiguous filter %q or missing ID", t.Name)
		}
		existingByName[t.Name] = t
	}

	for _, pair := range pairs {
		key := filterKey(pair)
		ids := portTMLIDs{}

		if len(pair.SrcPorts) > 0 {
			name := filterTMLName(filterSrcPortsPrefix, pair)
			id, err := zm.ensurePortTML(ctx, site, name, pair.SrcPorts, existingByName)
			if err != nil {
				return nil, fmt.Errorf("ensure src port TML %q: %w", name, err)
			}
			ids.SrcTMLID = id
		}
		if len(pair.DstPorts) > 0 {
			name := filterTMLName(filterDstPortsPrefix, pair)
			id, err := zm.ensurePortTML(ctx, site, name, pair.DstPorts, existingByName)
			if err != nil {
				return nil, fmt.Errorf("ensure dst port TML %q: %w", name, err)
			}
			ids.DstTMLID = id
		}
		if len(pair.DstIPs) > 0 {
			v4IPs, v6IPs := classifyIPs(pair.DstIPs)
			if len(v4IPs) > 0 {
				name := filterTMLName(filterDstIPsV4Prefix, pair)
				id, err := zm.ensureIPTML(ctx, site, name, "IPV4_ADDRESSES", v4IPs, existingByName)
				if err != nil {
					return nil, fmt.Errorf("ensure dst IPv4 TML %q: %w", name, err)
				}
				ids.DstIPv4TMLID = id
			}
			if len(v6IPs) > 0 {
				name := filterTMLName(filterDstIPsV6Prefix, pair)
				id, err := zm.ensureIPTML(ctx, site, name, "IPV6_ADDRESSES", v6IPs, existingByName)
				if err != nil {
					return nil, fmt.Errorf("ensure dst IPv6 TML %q: %w", name, err)
				}
				ids.DstIPv6TMLID = id
			}
		}
		result[key] = ids
	}
	return result, nil
}

// ensurePortTML creates a PORTS TML without changing a list referenced by an
// active policy. On filter changes it creates a content-versioned list first.
func (zm *ZoneManager) ensurePortTML(ctx context.Context, site, name string, ports []int, existingByName map[string]controller.TrafficMatchingList) (string, error) {
	items := make([]controller.TrafficMatchingListItem, 0, len(ports))
	for _, p := range ports {
		items = append(items, controller.TrafficMatchingListItem{Type: "PORT_NUMBER", Value: strconv.Itoa(p)})
	}

	return zm.ensureImmutableFilterTML(ctx, site, name, "PORTS", items, existingByName)
}

// ensureIPTML creates an IP-address TML without mutating an active filter.
// Addresses are written in canonical form, so 2001:DB8::10 and 2001:db8::10
// name the same list.
func (zm *ZoneManager) ensureIPTML(ctx context.Context, site, name, tmlType string, ips []string, existingByName map[string]controller.TrafficMatchingList) (string, error) {
	items := make([]controller.TrafficMatchingListItem, 0, len(ips))
	for _, ip := range ips {
		value := canonicalFilterIP(ip)
		item := controller.TrafficMatchingListItem{Type: addressItemType(value), Value: value}
		if !slices.Contains(items, item) {
			items = append(items, item)
		}
	}

	return zm.ensureImmutableFilterTML(ctx, site, name, tmlType, items, existingByName)
}

// canonicalFilterIP returns ip, an address or CIDR, in the form the ban lists
// use: lower-case compressed IPv6, IPv4-mapped addresses as IPv4, prefixes
// without host bits, and a prefix of one address as the bare address. A value
// that does not parse is returned as it is.
func canonicalFilterIP(ip string) string {
	if addr, err := netip.ParseAddr(ip); err == nil {
		return addr.Unmap().String()
	}
	prefix, err := netip.ParsePrefix(ip)
	if err != nil {
		return ip
	}
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}
	return prefix.Masked().String()
}

// ensureImmutableFilterTML returns the ID of a list holding exactly items,
// creating it when there is none. A list is never changed in place, since a
// policy may be using it: when the base name is taken by other contents, after
// a configuration change or an edit in the UniFi UI, the list gets the name
// with a hash of its contents, and when that one was edited too, a number after
// the hash. The policies then move to the new list and the orphan cleanup
// removes the old one.
func (zm *ZoneManager) ensureImmutableFilterTML(ctx context.Context, site, baseName, tmlType string, items []controller.TrafficMatchingListItem, existingByName map[string]controller.TrafficMatchingList) (string, error) {
	values := make([]string, 0, len(items))
	for _, item := range items {
		values = append(values, item.Type+":"+item.Value)
	}
	sort.Strings(values)
	digest := sha256.Sum256([]byte(tmlType + ":" + strings.Join(values, ",")))
	versionedName := baseName + "-" + hex.EncodeToString(digest[:6])
	name := ""
	// One more candidate than there are lists always leaves a free name.
	for i := range len(existingByName) + 2 {
		candidate := versionedName
		switch i {
		case 0:
			candidate = baseName
		case 1:
		default:
			candidate += "-" + strconv.Itoa(i)
		}
		found, exists := existingByName[candidate]
		if exists && found.Type == tmlType && tmlItemsMatch(found.Items, items) {
			return found.ID, nil
		}
		if !exists && name == "" {
			name = candidate
		}
	}
	if zm.preview {
		return "planned:" + name, nil
	}
	created, err := zm.ctrl.CreateTrafficMatchingList(ctx, site, controller.TrafficMatchingList{Name: name, Type: tmlType, Items: items})
	if err != nil {
		return "", fmt.Errorf("create filter TML %s: %w", name, err)
	}
	if created.ID == "" {
		return "", fmt.Errorf("filter %q created without an ID", name)
	}
	existingByName[name] = created
	zm.log.Info().Str("tml", name).Str("id", created.ID).Int("items", len(items)).Msg("created filter TML")
	return created.ID, nil
}

// tmlItemsMatch reports whether both item lists match the same traffic. How an
// address is written, the order and duplicates make no difference: a controller
// that stores a list in its own notation would otherwise look edited at every
// check.
func tmlItemsMatch(existing, desired []controller.TrafficMatchingListItem) bool {
	return maps.Equal(tmlItemSet(existing), tmlItemSet(desired))
}

func tmlItemSet(items []controller.TrafficMatchingListItem) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, item := range items {
		switch item.Type {
		case "IP_ADDRESS", "SUBNET":
			set[canonicalFilterIP(item.Value)] = true
		default:
			set[item.Type+":"+item.Value] = true
		}
	}
	return set
}

// dstIPTML returns the destination IP list for a policy of the given family,
// or "" when the pair has no destination IPs of that family.
func (ids portTMLIDs) dstIPTML(ipv6 bool) string {
	if ipv6 {
		return ids.DstIPv6TMLID
	}
	return ids.DstIPv4TMLID
}

// pairCoversFamily reports whether a pair needs block policies for the family.
// A pair limited to destination IPs of one family gets no policy for the other:
// UniFi rejects a policy whose destination list is of the other family (HTTP 500),
// and traffic of that family cannot reach those destinations anyway.
func pairCoversFamily(pair config.ZonePair, ipv6 bool) bool {
	if len(pair.DstIPs) == 0 {
		return true
	}
	v4, v6 := classifyIPs(pair.DstIPs)
	if ipv6 {
		return len(v6) > 0
	}
	return len(v4) > 0
}

// classifyIPs splits a list of IPs/CIDRs into IPv4 and IPv6 groups.
func classifyIPs(ips []string) (v4, v6 []string) {
	for _, ip := range ips {
		addr := ip
		if idx := strings.Index(ip, "/"); idx != -1 {
			addr = ip[:idx]
		}
		if parsed := net.ParseIP(addr); parsed != nil && parsed.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return
}

// cleanupOrphanedPortTMLs removes filter lists no longer referenced by the
// current pair configuration. IDs handle both base and content-versioned names.
// A list still referenced by any policy is kept: it may belong to another
// bouncer instance on the same site, or to a policy awaiting replacement.
func (zm *ZoneManager) cleanupOrphanedPortTMLs(ctx context.Context, site string, sitePortTMLs map[string]portTMLIDs) error {
	var errs []error
	expectedIDs := make(map[string]bool, len(sitePortTMLs)*4)
	for _, ids := range sitePortTMLs {
		for _, id := range []string{ids.SrcTMLID, ids.DstTMLID, ids.DstIPv4TMLID, ids.DstIPv6TMLID} {
			if id != "" {
				expectedIDs[id] = true
			}
		}
	}
	allTMLs, err := zm.ctrl.ListTrafficMatchingLists(ctx, site)
	if err != nil {
		zm.log.Warn().Err(err).Str("site", site).Msg("orphan port TML cleanup: failed to list TMLs")
		return err
	}
	var candidates []controller.TrafficMatchingList
	for _, t := range allTMLs {
		if !expectedIDs[t.ID] && isFilterTMLName(t.Name) {
			candidates = append(candidates, t)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	policies, err := zm.ctrl.ListZonePolicies(ctx, site)
	if err != nil {
		zm.log.Warn().Err(err).Str("site", site).Msg("orphan port TML cleanup: failed to list policies")
		return err
	}
	referenced := make(map[string]bool)
	for _, p := range policies {
		referenced[p.SrcPortTMLID] = true
		referenced[p.DstPortTMLID] = true
		referenced[p.DstIPTMLID] = true
	}
	for _, t := range candidates {
		if referenced[t.ID] {
			continue
		}
		if delErr := zm.ctrl.DeleteTrafficMatchingList(ctx, site, t.ID); delErr != nil {
			errs = append(errs, fmt.Errorf("delete orphaned filter %s: %w", t.Name, delErr))
			zm.log.Warn().Err(delErr).Str("tml", t.Name).Str("site", site).
				Msg("failed to delete orphaned block port TML")
		} else {
			zm.log.Info().Str("tml", t.Name).Str("site", site).
				Msg("deleted orphaned block port TML (zone pair removed from config)")
		}
	}
	return errors.Join(errs...)
}
