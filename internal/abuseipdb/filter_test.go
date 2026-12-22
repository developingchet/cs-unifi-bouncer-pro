package abuseipdb

import (
	"net/netip"
	"strconv"
	"testing"
	"time"
)

// detection returns a decision that passes every filter.
func detection(value string) Decision {
	return Decision{
		UUID: "uuid-" + value, Origin: "crowdsec", Scenario: "crowdsecurity/ssh-bf",
		Scope: "Ip", Type: "ban", Value: value, Duration: "4h",
	}
}

func TestLocalOrigin(t *testing.T) {
	for origin, want := range map[string]bool{
		"crowdsec": true, "cscli": true,
		"cscli-import": false, "CAPI": false, "lists": false, "lists:firehol": false, "Crowdsec": false, "": false,
	} {
		t.Run(origin, func(t *testing.T) { wantEqual(t, "local", LocalOrigin(origin), want) })
	}
}

func TestFilterAdmit(t *testing.T) {
	cfg := Config{
		Whitelist: []netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/28"),
			netip.MustParsePrefix("::ffff:203.0.113.32/123"),
			netip.MustParsePrefix("2001:db8:1::/48"),
		},
		ScenarioExclude: []string{" HTTP-Probing ", ""},
		MinDuration:     time.Hour,
	}
	with := func(change func(*Decision)) Decision {
		d := detection("198.51.100.1")
		change(&d)
		return d
	}
	scenario := func(s string) Decision { return with(func(d *Decision) { d.Scenario = s }) }
	value := func(s string) Decision { return with(func(d *Decision) { d.Value = s }) }
	duration := func(s string) Decision { return with(func(d *Decision) { d.Duration = s }) }
	tests := []struct {
		name string
		d    Decision
		want string
	}{
		{"detection", detection("198.51.100.1"), ""},
		{"type in another case", with(func(d *Decision) { d.Type = "Ban" }), ""},
		{"manual ban", with(func(d *Decision) { d.Origin = "cscli" }), skipManual},
		{"captcha", with(func(d *Decision) { d.Type = "captcha" }), skipType},
		{"scope in another case", with(func(d *Decision) { d.Scope = "IP" }), ""},
		{"range scope", with(func(d *Decision) { d.Scope = "Range" }), skipScope},
		{"network", value("198.51.100.0/24"), skipAddress},
		{"zone", value("fe80::1%eth0"), skipAddress},
		{"empty value", value(" "), skipAddress},
		{"private", value("192.168.1.1"), skipPrivate},
		{"mapped private", value("::ffff:10.0.0.1"), skipPrivate},
		{"whitelisted", value("203.0.113.7"), skipWhitelisted},
		{"whitelisted in mapped form", value("::ffff:203.0.113.7"), skipWhitelisted},
		{"whitelisted by a mapped prefix", value("203.0.113.40"), skipWhitelisted},
		{"whitelisted IPv6", value("2001:db8:1::5"), skipWhitelisted},
		{"next to the whitelist", value("203.0.113.16"), ""},
		{"Cloudflare proxy", value("162.158.90.1"), skipCloudflare},
		{"Cloudflare proxy over IPv6", value("2606:4700::6810:1"), skipCloudflare},
		{"private in NAT64", value("64:ff9b::192.168.1.1"), skipPrivate},
		{"private in 6to4", value("2002:c0a8:101::1"), skipPrivate},
		{"Teredo", value("2001:0:4136:e378::1"), skipPrivate},
		{"public IPv6", value("2a01:4f8::1"), ""},
		{"port scan from firewall logs", scenario("crowdsecurity/iptables-scan-multi_ports"), skipScenario},
		{"UDP flood", scenario("myorg/UDP-Flood"), skipScenario},
		{"SYN flood", scenario("myorg/syn-flood"), skipScenario},
		{"impossible travel", scenario("crowdsecurity/impossible-travel-user"), skipScenario},
		{"impossible travel with underscore", scenario("impossible_travel"), skipScenario},
		{"configured exclusion", scenario("crowdsecurity/http-probing"), skipScenario},
		{"short", duration("30m"), skipDuration},
		{"short by the delivery delay", duration("59m10s"), ""},
		{"fractional seconds", duration("3h59m59.5s"), ""},
		{"no duration", duration(""), skipDuration},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, reason := newFilter(cfg).admit(&tt.d, testStart)
			wantEqual(t, "reason", reason, tt.want)
			wantEqual(t, "candidate's reason", c.skip != "" || c.key == "", tt.want != "")
		})
	}
}

func TestFilterAdmit_Candidate(t *testing.T) {
	d := Decision{
		ID: 7, Origin: "cscli", Scenario: "manual 'ban' from 'web-01'", Scope: "Ip", Type: "ban",
		Value: "::ffff:198.51.100.1/128", Duration: "4h",
	}
	c, reason := newFilter(Config{ReportManual: true}).admit(&d, testStart)
	wantEqual(t, "reason", reason, "")
	wantEqual(t, "candidate", c, candidate{
		key:      "id:7:198.51.100.1",
		addr:     netip.MustParseAddr("198.51.100.1"),
		scenario: manualReason,
		manual:   true,
		endsAt:   testStart.Add(4 * time.Hour),
	})

	d.UUID = "7b1c"
	c, _ = newFilter(Config{ReportManual: true}).admit(&d, testStart)
	wantEqual(t, "key with a UUID as well", c.key, "id:7:198.51.100.1")
	d.ID = 0
	c, _ = newFilter(Config{ReportManual: true}).admit(&d, testStart)
	wantEqual(t, "key without an ID", c.key, "uuid:7b1c")
}

func TestFilterRecheck_ManualReportingTurnedOff(t *testing.T) {
	addr := netip.MustParseAddr("198.51.100.1")
	wantEqual(t, "manual", newFilter(Config{}).recheck(addr, manualReason, true), skipManual)
	wantEqual(t, "detection", newFilter(Config{}).recheck(addr, "ssh-bf", false), "")
}

func TestParseAddr(t *testing.T) {
	for input, want := range map[string]string{
		"203.0.113.42":            "203.0.113.42",
		" 203.0.113.42\n":         "203.0.113.42",
		"203.0.113.42/32":         "203.0.113.42",
		"2001:DB8:0:0::1":         "2001:db8::1",
		"2001:db8::1/128":         "2001:db8::1",
		"::ffff:203.0.113.42":     "203.0.113.42",
		"::ffff:cb00:712a":        "203.0.113.42",
		"::ffff:203.0.113.42/128": "203.0.113.42",
	} {
		t.Run(input, func(t *testing.T) {
			addr, err := parseAddr(input)
			if err != nil {
				t.Fatal(err)
			}
			wantEqual(t, "address", addr.String(), want)
		})
	}
	for _, input := range []string{
		"", "not-an-ip", "203.0.113", "203.0.113.256", "203.0.113.42:80", "203.0.113.0/24", "2001:db8::/64",
		"203.0.113.42/33", "203.0.113.42/", "/32", "fe80::1%eth0", "203.0.113.42 198.51.100.1",
	} {
		t.Run("invalid "+input, func(t *testing.T) {
			if addr, err := parseAddr(input); err == nil {
				t.Errorf("parseAddr(%q) = %s, want an error", input, addr)
			}
		})
	}
}

func TestPrivateRanges(t *testing.T) {
	f := newFilter(Config{})
	tests := map[string][]string{
		skipPrivate: {
			"10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.255",
			"127.0.0.1", "169.254.0.1", "0.0.0.0", "100.64.0.1", "100.127.255.255", "192.0.0.8", "198.18.0.1",
			"198.19.255.255", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255", "::", "::1",
			"fe80::1", "fc00::1", "fdab::1234", "ff02::1", "fec0::1", "100::1", "::192.168.0.1",
			"64:ff9b::a00:1", "64:ff9b:1::1", "2001::1", "2002:a00:1::1",
		},
		"": {
			"8.8.8.8", "1.1.1.1", "172.15.255.255", "172.32.0.0", "169.253.255.255", "100.63.255.255",
			"100.128.0.0", "203.0.113.42", "2001:db8::1", "2001:4860:4860::8888", "64:ff9b:2::1", "100:0:0:1::1",
		},
	}
	for want, addrs := range tests {
		for _, addr := range addrs {
			t.Run(addr, func(t *testing.T) {
				wantEqual(t, "reason", f.recheck(netip.MustParseAddr(addr), "ssh-bf", false), want)
			})
		}
	}
}

// FuzzAdmitPrivate checks that no private, loopback, link-local, multicast or
// unspecified address is ever admitted, whether the decision carries it bare,
// as a prefix or in IPv4-mapped IPv6 form.
func FuzzAdmitPrivate(f *testing.F) {
	f.Add([]byte{10, 0, 0, 1}, uint8(32))
	f.Add([]byte{192, 168, 1, 1}, uint8(24))
	f.Add([]byte{224, 0, 0, 1}, uint8(4))
	f.Add([]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, uint8(128))
	f.Add([]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, uint8(64))
	filter := newFilter(Config{})
	f.Fuzz(func(t *testing.T, raw []byte, bits uint8) {
		addr, ok := netip.AddrFromSlice(raw)
		if !ok {
			return
		}
		addr = addr.Unmap()
		if !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() &&
			!addr.IsMulticast() && !addr.IsUnspecified() {
			return
		}
		forms := []string{addr.String(), addr.String() + "/" + strconv.Itoa(int(bits)%(addr.BitLen()+1))}
		if addr.Is4() {
			forms = append(forms, netip.AddrFrom16(addr.As16()).String())
		}
		for _, form := range forms {
			d := detection(form)
			if _, reason := filter.admit(&d, testStart); reason == "" {
				t.Errorf("a decision about %q is admitted, although %s is not public", form, addr)
			}
		}
	})
}
