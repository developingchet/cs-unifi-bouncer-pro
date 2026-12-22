package blocklist

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
)

const (
	// shrinkGuardMinPrevious is the smallest previous feed size the shrink
	// guard applies to. A short list can legitimately halve between fetches.
	shrinkGuardMinPrevious = 50
	// shrinkGuardDivisor makes a fetch with fewer than 1/divisor of the
	// previous entries count as a shrink. 2 means below half.
	shrinkGuardDivisor = 2
)

// feedScan is the outcome of reading one feed body.
type feedScan struct {
	entries []banstate.ClaimRequest
	seen    map[string]struct{}
	// valid counts the entries that parsed, before country filtering and
	// the protection checks; it measures the feed itself.
	valid    int
	skipped  int
	filtered int
	// untagged counts the filtered entries that carried no country code.
	untagged int
	invalid  int
}

// scanFeed reads a feed line by line and keeps the entries that pass the
// country filter and the range guards. A compact fingerprint set counts
// distinct valid addresses before country filtering so duplicate lines cannot
// defeat the shrink guard without retaining every rejected entry.
func (m *Manager) scanFeed(body io.Reader, feed Feed) (feedScan, error) {
	scan := feedScan{seen: make(map[string]struct{})}
	rawSeen := map[uint64]struct{}{}
	seed := maphash.MakeSeed()
	scanner := bufio.NewScanner(body)
	for scanner.Scan() {
		raw := scanner.Text()
		line := feedLineValue(raw)
		if line == "" {
			continue
		}
		ip, ipv6, ok := parseEntry(line)
		if !ok {
			scan.skipped++
			scan.invalid++
			continue
		}
		rawSeen[maphash.String(seed, ip)] = struct{}{}
		scan.valid = len(rawSeen)
		if !feed.filtered() && scan.valid > maxFeedEntries {
			return scan, fmt.Errorf("blocklist exceeds %d unique entries", maxFeedEntries)
		}
		if country := feedLineCountry(raw); feed.filtered() && !feed.allows(country) {
			scan.filtered++
			if country == "" {
				scan.untagged++
			}
			continue
		}
		if ipv6 && m.IPv6Disabled {
			scan.seen[ip] = struct{}{}
			scan.skipped++
			continue
		}
		if m.unbannable(ip, ipv6) {
			scan.skipped++
			continue
		}
		if _, duplicate := scan.seen[ip]; duplicate {
			continue
		}
		if len(scan.entries) >= maxFeedEntries {
			return scan, fmt.Errorf("blocklist exceeds %d unique entries", maxFeedEntries)
		}
		scan.seen[ip] = struct{}{}
		scan.entries = append(scan.entries, banstate.ClaimRequest{IP: ip, IPv6: ipv6})
	}
	if err := scanner.Err(); err != nil {
		return scan, fmt.Errorf("scan blocklist: %w", err)
	}
	if share := ipv4Coverage(scan.entries); share > float64(m.maxCoverage)/100 {
		return scan, fmt.Errorf("blocklist covers %.0f%% of the IPv4 address space, over the limit of %d%%", share*100, m.maxCoverage)
	}
	return scan, nil
}

// ipv4Coverage returns the share of the IPv4 address space, from 0 to 1, that
// entries cover together. Overlapping entries count once.
func ipv4Coverage(entries []banstate.ClaimRequest) float64 {
	type span struct{ first, last uint64 }
	spans := make([]span, 0, len(entries))
	for _, e := range entries {
		if e.IPv6 {
			continue
		}
		prefix, err := netip.ParsePrefix(e.IP)
		if err != nil {
			addr, err := netip.ParseAddr(e.IP)
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if !prefix.Addr().Is4() {
			continue
		}
		octets := prefix.Masked().Addr().As4()
		first := uint64(binary.BigEndian.Uint32(octets[:]))
		spans = append(spans, span{first, first + 1<<(32-prefix.Bits()) - 1})
	}
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.first, b.first) })
	var covered, next uint64 // next is the first address not counted yet
	for _, s := range spans {
		if first := max(s.first, next); first <= s.last {
			covered += s.last - first + 1
			next = s.last + 1
		}
	}
	return float64(covered) / (1 << 32)
}

// unbannable reports whether a feed entry must be skipped: private,
// whitelisted, or a range shorter than the configured minimum prefix.
func (m *Manager) unbannable(ip string, ipv6 bool) bool {
	return decision.Unbannable(ip, ipv6, m.protected) ||
		decision.TooBroadFor(ip, ipv6, m.minPrefixV4, m.minPrefixV6)
}

// noMatchError describes a feed whose entries were all rejected by the
// country filter.
func noMatchError(feed Feed, scan feedScan) error {
	if len(feed.Include) > 0 && scan.untagged == scan.filtered {
		return fmt.Errorf("country filter cannot apply: none of the %d entries carries a country code, so the feed format may have changed; previous bans kept", scan.filtered)
	}
	return fmt.Errorf("country filter matched none of the %d entries; previous bans kept", scan.filtered)
}

// previousSize returns the distinct pre-filter entry count from the feed's
// last complete import. Older databases without a stored checkpoint fall back
// to the active claim count as a lower bound.
func (m *Manager) previousSize(feed Feed) (int, error) {
	source := feed.sourceKey()
	if n, ok := m.lastSize[source]; ok {
		return n, nil
	}
	// Older databases lack a raw count. The number of active claims is a lower bound.
	return m.claims.CountSource(source)
}

func (m *Manager) shrunk(source string, previous, current int) bool {
	if previous < shrinkGuardMinPrevious || current*shrinkGuardDivisor >= previous {
		return false
	}
	return m.maxOutage <= 0 || time.Since(m.lastGood[source]) < m.maxOutage
}
