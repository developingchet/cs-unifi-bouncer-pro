package decision

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ParseAndSanitize parses an IP or CIDR string and returns the canonical form.
// Returns an error for unparseable inputs.
func ParseAndSanitize(value string) (string, bool, error) {
	value = strings.TrimSpace(value)

	// Try CIDR first
	if strings.Contains(value, "/") {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return "", false, fmt.Errorf("invalid CIDR %q: %w", value, err)
		}
		if addr, ok := HostPrefixAddress(network.String()); ok {
			return addr, false, nil
		}
		return network.String(), true, nil
	}

	// Try plain IP
	ip := net.ParseIP(value)
	if ip == nil {
		return "", false, fmt.Errorf("invalid IP address %q", value)
	}

	// Detect IPv4-mapped IPv6 (e.g. ::ffff:1.2.3.4) and normalize to IPv4
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String(), false, nil
	}
	return ip.String(), false, nil
}

// HostPrefixAddress returns the bare address of a single-host prefix (an
// IPv4 /32 or IPv6 /128) and true, or false for anything else. UniFi firewall
// groups reject host prefixes (api.err.FirewallGroupInvalidArgs) and accept
// the bare address, so bans are always stored in that form.
func HostPrefixAddress(value string) (string, bool) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.IsSingleIP() {
		return "", false
	}
	return prefix.Addr().Unmap().String(), true
}

// IsIPv6 returns true if the string is an IPv6 address or CIDR.
func IsIPv6(value string) bool {
	if strings.Contains(value, "/") {
		ip, _, err := net.ParseCIDR(value)
		if err != nil {
			return false
		}
		return ip.To4() == nil
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return false
	}
	return ip.To4() == nil
}

// IsPrivate returns true if the IP/CIDR is or overlaps a private, loopback,
// link-local, multicast or otherwise reserved range, none of which can be the
// source of internet traffic. Documentation ranges are not included.
func IsPrivate(value string) bool {
	var ip net.IP
	var network *net.IPNet
	if strings.Contains(value, "/") {
		parsedIP, parsedNetwork, err := net.ParseCIDR(value)
		if err != nil {
			return false
		}
		ip = parsedIP
		network = parsedNetwork
	} else {
		ip = net.ParseIP(value)
	}
	if ip == nil {
		return false
	}

	// Normalize to 16-byte form for consistent checking
	ip16 := ip.To16()

	for _, block := range privateBlocks {
		if block.Contains(ip16) || (network != nil && networksOverlap(network, block)) {
			return true
		}
	}
	return false
}

// privateBlocks contains the ranges IsPrivate rejects.
var privateBlocks = func() []*net.IPNet {
	cidrs := []string{
		// IPv4
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"100.64.0.0/10", // CGNAT (RFC 6598)
		"0.0.0.0/8",     // this network
		"192.0.0.0/24",  // IETF protocol assignments (RFC 6890)
		"198.18.0.0/15", // benchmarking (RFC 2544)
		"224.0.0.0/4",   // multicast
		"240.0.0.0/4",   // reserved and limited broadcast
		// IPv4-mapped in IPv6
		"::ffff:10.0.0.0/104",
		"::ffff:172.16.0.0/108",
		"::ffff:192.168.0.0/112",
		"::ffff:127.0.0.0/104",
		// IPv6
		"::1/128",   // loopback
		"fe80::/10", // link-local
		"fc00::/7",  // ULA (fc00::/8 and fd00::/8)
		"100::/64",  // discard-only (RFC 6666)
		"::/128",    // unspecified
		"ff00::/8",  // multicast
	}
	blocks := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, block, err := net.ParseCIDR(cidr)
		if err != nil {
			panic("invalid private CIDR: " + cidr)
		}
		blocks = append(blocks, block)
	}
	return blocks
}()

// IsWhitelisted checks if ip is covered by any of the whitelist CIDR entries.
func IsWhitelisted(ip string, whitelist []*net.IPNet) bool {
	var parsed net.IP
	var network *net.IPNet
	if strings.Contains(ip, "/") {
		p, parsedNetwork, err := net.ParseCIDR(ip)
		if err != nil {
			return false
		}
		parsed = p
		network = parsedNetwork
	} else {
		parsed = net.ParseIP(ip)
		if parsed == nil {
			return false
		}
	}

	for _, wl := range whitelist {
		if wl.Contains(parsed) || (network != nil && networksOverlap(network, wl)) {
			return true
		}
	}
	return false
}

// networksOverlap reports whether either network contains the other's base IP.
// CIDR blocks are contiguous, so this detects every overlap for like families.
func networksOverlap(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP)
}

// ParseWhitelist parses a slice of IP/CIDR strings into net.IPNet entries.
func ParseWhitelist(entries []string) ([]*net.IPNet, error) {
	result := make([]*net.IPNet, 0, len(entries))
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !strings.Contains(e, "/") {
			// Single IP: convert to /32 or /128
			ip := net.ParseIP(e)
			if ip == nil {
				return nil, fmt.Errorf("invalid whitelist entry %q", e)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			e = fmt.Sprintf("%s/%d", ip.String(), bits)
		}
		_, cidr, err := net.ParseCIDR(e)
		if err != nil {
			return nil, fmt.Errorf("invalid whitelist CIDR %q: %w", e, err)
		}
		result = append(result, cidr)
	}
	return result, nil
}
