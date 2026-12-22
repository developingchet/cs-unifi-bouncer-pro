package abuseipdb

import "testing"

func TestMapScenario(t *testing.T) {
	tests := []struct {
		scenario string
		expected []int
		desc     string
	}{
		// Priority 1: SSH
		{"crowdsecurity/ssh-bf", []int{CatSSH, CatBruteForce}, "ssh brute force"},
		{"crowdsecurity/ssh-slow-bf", []int{CatSSH, CatBruteForce}, "ssh slow brute force"},
		{"ssh-cve-2024-6387", []int{CatSSH, CatBruteForce}, "ssh CVE (ssh matches before cve)"},

		// Priority 2: FTP
		{"crowdsecurity/ftp-bf", []int{CatFTPBruteForce, CatBruteForce}, "ftp brute force"},

		// Priority 3: SQL injection
		{"http-sqli-probing", []int{CatSQLInjection, CatWebAppAttack}, "sql injection probing"},
		{"sql-injection-attempt", []int{CatSQLInjection, CatWebAppAttack}, "sql-inj pattern"},
		{"sql_injection", []int{CatSQLInjection, CatWebAppAttack}, "sql_inj pattern"},

		// Priority 4: XSS
		{"http-xss-probing", []int{CatWebAppAttack}, "xss probing"},

		// Priority 5: CMS
		{"http-bf-wordpress_bf", []int{CatBruteForce, CatWebAppAttack}, "wordpress brute force"},
		{"wordpress-scan", []int{CatBruteForce, CatWebAppAttack}, "wordpress scan"},
		{"drupal-cve-2018-7600", []int{CatBruteForce, CatWebAppAttack}, "drupal CVE"},
		{"joomla-bf", []int{CatBruteForce, CatWebAppAttack}, "joomla brute force"},
		{"wp-login-bf", []int{CatBruteForce, CatWebAppAttack}, "wp-login brute force"},

		// Priority 6: Ping/ICMP -- precedes DDoS so "ping-flood" matches PingOfDeath not DDoS
		{"ping-flood", []int{CatPingOfDeath}, "ping-flood matches ping before flood"},
		{"icmp-flood", []int{CatPingOfDeath}, "icmp flood"},

		// Priority 7: DDoS
		{"http-dos-generic", []int{CatDDoSAttack}, "HTTP DoS"},
		{"ddos", []int{CatDDoSAttack}, "plain ddos"},
		{"syn-flood", []int{CatDDoSAttack}, "syn flood"},
		{"http-flood", []int{CatDDoSAttack}, "http flood"},

		// Priority 8: Proxy/Tor
		{"http-open-proxy", []int{CatOpenProxy}, "open proxy"},
		{"tor-exit-node", []int{CatOpenProxy}, "tor exit node"},

		// Priority 9: Bad bots
		{"http-crawl-non_statics", []int{CatBadWebBot}, "web crawler"},
		{"bad-user-agent", []int{CatBadWebBot}, "bad user agent"},
		{"w00tw00t", []int{CatBadWebBot}, "w00tw00t scanner"},

		// Priority 10: Specific scanner tools (PortScan only -- precedes generic scan)
		{"iptables-scan-multi_ports", []int{CatPortScan}, "iptables scan (specific tool rule matches before generic scan)"},
		{"nmap-scan", []int{CatPortScan}, "nmap scan"},
		{"masscan-sweep", []int{CatPortScan}, "masscan"},

		// Priority 11: AppSec
		{"appsec-native", []int{CatWebAppAttack}, "appsec native"},
		{"vpatch-env-access", []int{CatWebAppAttack}, "vpatch"},

		// Priority 12: Named brute force
		{"bruteforce", []int{CatBruteForce}, "plain bruteforce"},
		{"fortigate-vpn-bf", []int{CatBruteForce}, "vpn brute force"},

		// Priority 13: Exploits -- precedes probing/scan so "path-traversal-probing" matches traversal not probing
		{"http-backdoors-attempts", []int{CatWebAppAttack, CatExploitedHost}, "backdoor"},
		{"path-traversal-probing", []int{CatWebAppAttack, CatExploitedHost}, "path traversal"},
		{"apache-log4j2-cve-2021-44228", []int{CatWebAppAttack, CatExploitedHost}, "log4j (matches log4 pattern)"},
		{"rce-attempt", []int{CatWebAppAttack, CatExploitedHost}, "RCE"},
		{"lfi-attempt", []int{CatWebAppAttack, CatExploitedHost}, "LFI"},
		{"rfi-attempt", []int{CatWebAppAttack, CatExploitedHost}, "RFI"},

		// Priority 14: CVE
		{"grafana-cve-2021-43798", []int{CatWebAppAttack, CatExploitedHost}, "grafana CVE"},

		// Priority 15: Probing/Scanning (generic)
		{"http-probing", []int{CatPortScan, CatWebAppAttack}, "http probing"},

		// Priority 16: IoT
		{"mirai-generic", []int{CatIoTTargeted, CatExploitedHost}, "mirai"},
		{"telnet-bf", []int{CatIoTTargeted, CatExploitedHost}, "telnet"},

		// Priority 17: Email spam
		{"smtp-spam", []int{CatEmailSpam, CatBruteForce}, "smtp spam"},
		{"imap-bf", []int{CatEmailSpam, CatBruteForce}, "imap brute force"},

		// Priority 18: Spam seen by a mail server
		{"crowdsecurity/postfix-spam", []int{CatEmailSpam}, "postfix spam"},
		{"crowdsecurity/dovecot-spam", []int{CatEmailSpam}, "dovecot spam"},
		{"crowdsecurity/exim-spam", []int{CatEmailSpam}, "exim spam"},
		{"sendmail_spam", []int{CatEmailSpam}, "sendmail spam"},

		// Priority 19: Web spam -- precedes http/web so "http-spam" matches web spam not web app attack
		{"http-spam", []int{CatWebSpam, CatBlogSpam}, "http spam"},
		{"web-spam", []int{CatWebSpam, CatBlogSpam}, "web spam"},
		{"blog-comment-spam", []int{CatWebSpam, CatBlogSpam}, "blog comment spam"},

		// Priority 20: Phishing
		{"phishing-url", []int{CatPhishing}, "phishing"},

		// Priority 21: Spoofing
		{"ip-spoofing", []int{CatSpoofing}, "spoofing"},

		// Priority 22: VPN
		{"vpn-detection", []int{CatVPNIP}, "vpn"},

		// Priority 23: DNS
		{"dns-amplification", []int{CatDNSCompromise}, "dns"},

		// Priority 24: VoIP
		{"voip-bf", []int{CatFraudVoIP}, "voip"},

		// Priority 25: Fraud
		{"credit-card-fraud", []int{CatFraudOrders}, "fraud"},

		// Priority 26: Authelia
		{"LePresidente/authelia-bf", []int{CatBruteForce}, "authelia brute force"},

		// Priority 27: Port scan (generic)
		{"closed-port-access", []int{CatPortScan}, "port as a whole word"},

		// Priority 28: Generic web -- precedes brute/-bf so "nginx-bf" matches nginx not -bf
		{"nginx-bf", []int{CatWebAppAttack}, "nginx brute force"},
		{"apache-generic", []int{CatWebAppAttack}, "apache generic"},

		// Priority 29: Generic brute force
		{"generic-bf", []int{CatBruteForce}, "generic brute force"},
		{"rdp-bf", []int{CatBruteForce}, "rdp brute force"},
		{"sip-bf", []int{CatBruteForce}, "sip brute force"},
		{"vnc-bf", []int{CatBruteForce}, "vnc brute force"},

		// Default fallback
		{"unknown-scenario", []int{CatHacking}, "unknown falls back to hacking"},
		{"completely-random", []int{CatHacking}, "random falls back to hacking"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			wantEqual(t, tt.scenario, MapScenario(tt.scenario), tt.expected)
		})
	}
}

func TestMapScenario_CaseAndAuthor(t *testing.T) {
	for _, scenario := range []string{"ssh-bf", "SSH-BF", "CrowdSecurity/SSH-BF", "myorg/ssh-bf"} {
		wantEqual(t, scenario, MapScenario(scenario), []int{CatSSH, CatBruteForce})
	}
}

// TestMapScenario_KeywordInsideWord uses scenario names from the CrowdSec Hub
// and typical manual reasons that contain a short keyword inside a longer word.
func TestMapScenario_KeywordInsideWord(t *testing.T) {
	tests := []struct {
		scenario string
		inside   string
		expected []int
	}{
		{"crowdsecurity/fortinet-vpn-bruteforce", "rce", []int{CatBruteForce}},
		{"crowdsecurity/kasm-bruteforce", "rce", []int{CatBruteForce}},
		{"crowdsecurity/k8s-audit-api-server-bruteforce", "rce", []int{CatBruteForce}},
		{"gilbsgilbs/qbittorrent-bf", "tor", []int{CatBruteForce}},
		{"crowdsecurity/teleport-bf", "port", []int{CatBruteForce}},
		{"pserranoa/openvpn-bf", "vpn", []int{CatBruteForce}},
		{"brute force", "rce", []int{CatBruteForce}},
		{"brute-force", "rce", []int{CatBruteForce}},
		{"directory-bruteforce", "tor", []int{CatBruteForce}},
		{"scraping", "ping", []int{CatBadWebBot}},
		{"abuse report", "port", []int{CatHacking}},
		{"riot-control", "iot", []int{CatHacking}},
		{"wildcard-lookup", "card", []int{CatHacking}},
		{"resource-exhaustion", "rce", []int{CatHacking}},
		{"sqlite-access", "sqli", []int{CatHacking}},
	}
	for _, tt := range tests {
		t.Run(tt.scenario, func(t *testing.T) {
			wantEqual(t, tt.inside+" inside a longer word", MapScenario(tt.scenario), tt.expected)
		})
	}
}

// TestMapScenario_KeywordAsWord checks that the keywords matched as whole
// words are recognised next to every separator.
func TestMapScenario_KeywordAsWord(t *testing.T) {
	tests := []struct {
		scenario string
		expected []int
	}{
		{"crowdsecurity/netgear_rce", []int{CatWebAppAttack, CatExploitedHost}},
		{"crowdsecurity/http-sqli-probing", []int{CatSQLInjection, CatWebAppAttack}},
		{"SQLInjection", []int{CatSQLInjection, CatWebAppAttack}},
		{"Tor exit node", []int{CatOpenProxy}},
		{"ping flood", []int{CatPingOfDeath}},
		{"iot_botnet", []int{CatIoTTargeted, CatExploitedHost}},
		{"multi_ports", []int{CatPortScan}},
		{"credit card testing", []int{CatFraudOrders}},
		{"rdp login attempts", []int{CatBruteForce}},
		{"crowdsecurity/proftpd-bf", []int{CatFTPBruteForce, CatBruteForce}},
	}
	for _, tt := range tests {
		t.Run(tt.scenario, func(t *testing.T) {
			wantEqual(t, "categories", MapScenario(tt.scenario), tt.expected)
		})
	}
}
