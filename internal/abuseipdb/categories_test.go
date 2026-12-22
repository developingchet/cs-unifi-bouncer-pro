package abuseipdb

import "testing"

// The IDs are AbuseIPDB's and run from 1 to 23 without a gap.
func TestCategoryNames(t *testing.T) {
	wantEqual(t, "number of categories", len(CategoryName), 23)
	for id := CatDNSCompromise; id <= CatIoTTargeted; id++ {
		if CategoryName[id] == "" {
			t.Errorf("category %d has no display name", id)
		}
	}
	for id, name := range map[int]string{
		1: "DNS Compromise", 4: "DDoS Attack", 11: "Email Spam", 14: "Port Scan", 15: "Hacking",
		18: "Brute-Force", 21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
	} {
		wantEqual(t, "category name", CategoryName[id], name)
	}
}
