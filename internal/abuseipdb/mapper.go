package abuseipdb

import (
	"slices"
	"strings"
	"unicode"
)

// rule maps a scenario to categories when the scenario contains one of
// patterns anywhere, or one of words as a whole word. Keywords that also occur
// inside unrelated words ("rce" in "force", "tor" in "qbittorrent", "port" in
// "teleport") belong in words.
type rule struct {
	patterns   []string
	words      []string
	categories []int
}

// rules is ordered: the first match wins.
var rules = []rule{
	// Priority 1: SSH
	{patterns: []string{"ssh"}, categories: []int{CatSSH, CatBruteForce}},
	// Priority 2: FTP
	{patterns: []string{"ftp"}, categories: []int{CatFTPBruteForce, CatBruteForce}},
	// Priority 3: SQL injection
	{patterns: []string{"sql-inj", "sql_inj", "sqlinj"}, words: []string{"sqli"}, categories: []int{CatSQLInjection, CatWebAppAttack}},
	// Priority 4: XSS
	{patterns: []string{"xss"}, categories: []int{CatWebAppAttack}},
	// Priority 5: CMS
	{patterns: []string{"wordpress", "wp-login", "wp_login", "drupal", "joomla", "magento", "prestashop"}, categories: []int{CatBruteForce, CatWebAppAttack}},
	// Priority 6: Ping/ICMP -- must precede DDoS/flood to avoid "ping-flood" matching flood first
	{patterns: []string{"icmp"}, words: []string{"ping"}, categories: []int{CatPingOfDeath}},
	// Priority 7: DDoS
	{patterns: []string{"http-dos", "http-flood", "ddos", "flood", "-dos"}, categories: []int{CatDDoSAttack}},
	// Priority 8: Proxy/Tor
	{patterns: []string{"open-proxy", "open_proxy", "proxy"}, words: []string{"tor"}, categories: []int{CatOpenProxy}},
	// Priority 9: Bad bots
	{patterns: []string{"crawl", "bad-user-agent", "bad_user_agent", "robot", "scraper", "scraping", "spider", "w00tw00t"}, categories: []int{CatBadWebBot}},
	// Priority 10: Specific scanner tools -- must precede generic scan to avoid overlap
	{patterns: []string{"nmap", "masscan", "zmap", "iptables"}, categories: []int{CatPortScan}},
	// Priority 11: AppSec
	{patterns: []string{"appsec", "vpatch"}, categories: []int{CatWebAppAttack}},
	// Priority 12: Named brute force -- must precede the generic keywords so "vpn-bruteforce" and "openvpn-bf" are not reported as a VPN exit IP
	{patterns: []string{"bruteforce", "brute-force", "brute_force", "brute force", "vpn-bf", "vpn_bf"}, categories: []int{CatBruteForce}},
	// Priority 13: Exploits -- must precede probing/scan so "path-traversal-probing" matches traversal not probing
	{patterns: []string{"backdoor", "exploit", "traversal", "path-trav", "log4", "spring4", "sensitive"}, words: []string{"rce", "lfi", "rfi"}, categories: []int{CatWebAppAttack, CatExploitedHost}},
	// Priority 14: CVE
	{patterns: []string{"cve"}, categories: []int{CatWebAppAttack, CatExploitedHost}},
	// Priority 15: Probing/Scanning (generic)
	{patterns: []string{"probing", "scan", "enum"}, categories: []int{CatPortScan, CatWebAppAttack}},
	// Priority 16: IoT
	{patterns: []string{"mirai", "telnet"}, words: []string{"iot"}, categories: []int{CatIoTTargeted, CatExploitedHost}},
	// Priority 17: Email spam
	{patterns: []string{"smtp", "email-spam", "email_spam", "imap", "pop3"}, categories: []int{CatEmailSpam, CatBruteForce}},
	// Priority 18: Spam seen by a mail server -- names the server, so that spam posted to a website stays web spam
	{patterns: []string{"mail-spam", "mail_spam", "postfix-spam", "postfix_spam", "dovecot-spam", "dovecot_spam", "exim-spam", "exim_spam"}, categories: []int{CatEmailSpam}},
	// Priority 19: Web spam -- must precede http/web to avoid "http-spam" matching http first
	{patterns: []string{"http-spam", "web-spam", "comment-spam", "blog-spam", "comment_spam"}, categories: []int{CatWebSpam, CatBlogSpam}},
	// Priority 20: Phishing
	{patterns: []string{"phish"}, categories: []int{CatPhishing}},
	// Priority 21: Spoofing
	{patterns: []string{"spoof"}, categories: []int{CatSpoofing}},
	// Priority 22: VPN
	{words: []string{"vpn"}, categories: []int{CatVPNIP}},
	// Priority 23: DNS
	{patterns: []string{"dns"}, categories: []int{CatDNSCompromise}},
	// Priority 24: VoIP
	{patterns: []string{"voip"}, categories: []int{CatFraudVoIP}},
	// Priority 25: Fraud
	{patterns: []string{"fraud"}, words: []string{"card", "cards", "carding", "creditcard"}, categories: []int{CatFraudOrders}},
	// Priority 26: Authelia
	{patterns: []string{"authelia"}, categories: []int{CatBruteForce}},
	// Priority 27: Port scan (generic)
	{words: []string{"port", "ports"}, categories: []int{CatPortScan}},
	// Priority 28: Generic web -- must precede brute/-bf so "nginx-bf" matches nginx not -bf
	{patterns: []string{"http", "web", "nginx", "apache", "iis"}, categories: []int{CatWebAppAttack}},
	// Priority 29: Generic brute force
	{patterns: []string{"brute", "-bf", "_bf", "vnc"}, words: []string{"rdp", "xrdp", "sip", "pjsip", "sipvicious"}, categories: []int{CatBruteForce}},
}

// MapScenario converts a CrowdSec scenario name to AbuseIPDB category IDs.
// The scenario is lowercased and the author prefix is stripped before matching.
// Words are the runs of letters and digits between any other characters.
// First match wins; returns {15} (Hacking) if no rule matches.
func MapScenario(scenario string) []int {
	s := strings.ToLower(stripAuthor(scenario))

	words := strings.FieldsFunc(s, func(c rune) bool {
		return !unicode.IsLetter(c) && !unicode.IsDigit(c)
	})
	for _, r := range rules {
		if r.matches(s, words) {
			return r.categories
		}
	}

	return []int{CatHacking}
}

func (r rule) matches(scenario string, words []string) bool {
	return slices.ContainsFunc(r.patterns, func(p string) bool { return strings.Contains(scenario, p) }) ||
		slices.ContainsFunc(r.words, func(w string) bool { return slices.Contains(words, w) })
}
