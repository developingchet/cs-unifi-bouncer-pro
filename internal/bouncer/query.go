package bouncer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

const StatusPath = "/status/query"
const MaxHistory = 200

type Summary struct {
	storage.Counts
	Bytes     int64
	Freshness map[string]storage.Checkpoint
}
type AddressMatch struct {
	Key, Kind             string
	RecordedAt, ExpiresAt time.Time
	Pending               bool
	Sources               map[string]time.Time
	Sites                 map[string]string
}
type StatusReport struct {
	AsOf    time.Time
	Live    bool
	Summary *Summary             `json:",omitempty"`
	Query   string               `json:",omitempty"`
	Matches []AddressMatch       `json:",omitempty"`
	Events  []storage.EventEntry `json:",omitempty"`
}

func (c *control) queryStatus(w http.ResponseWriter, r *http.Request) {
	state := c.ready(w)
	if state == nil {
		return
	}
	store, ok := state.actions.History.(storage.Store)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{Error: "status unavailable"})
		return
	}
	q := r.URL.Query()
	limit := 50
	if q.Has("limit") {
		limit, _ = strconv.Atoi(q.Get("limit"))
	}
	ip := q.Get("ip")
	if limit < 1 || limit > MaxHistory {
		writeJSON(w, 400, ErrorResponse{Error: "invalid history limit"})
		return
	}
	if ip != "" {
		canonical, _, err := decision.ParseAndSanitize(ip)
		if err != nil {
			writeJSON(w, 400, ErrorResponse{Error: "invalid address"})
			return
		}
		ip = canonical
	}
	result, err := ReadStatus(store, ip, limit, state.actions)
	if err == nil && result.Summary != nil {
		result.Summary.Freshness, err = liveCheckpoints(store)
	}
	if err != nil {
		c.log.Warn().Err(err).Msg("read status")
		writeJSON(w, 500, ErrorResponse{Error: "could not read status"})
		return
	}
	data, err := json.Marshal(result)
	if err != nil || len(data) > 1<<20 {
		writeJSON(w, http.StatusRequestEntityTooLarge, ErrorResponse{Error: "status result exceeds 1 MiB, reduce history limit"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func ReadStatus(store storage.Store, ip string, limit int, a *ManualActions) (StatusReport, error) {
	report := StatusReport{AsOf: time.Now().UTC(), Live: a != nil, Query: ip}
	if ip == "" {
		s, err := readSummary(store, report.AsOf)
		report.Summary = s
		return report, err
	}
	if limit < 1 || limit > MaxHistory {
		return report, fmt.Errorf("history limit must be 1 to %d", MaxHistory)
	}
	// Probe at most one key per prefix length, including for a CIDR query.
	addr, err := netip.ParseAddr(ip)
	bits := addr.BitLen()
	if err != nil {
		prefix, e := netip.ParsePrefix(ip)
		if e != nil {
			return report, e
		}
		addr, bits = prefix.Addr(), prefix.Bits()
	}
	var groups map[string]storage.GroupRecord
	if a == nil {
		groups, err = store.ListGroups()
		if err != nil {
			return report, err
		}
	}
	keys := make([]string, 0, bits+1)
	for n := bits; n >= 0; n-- {
		key := ip
		if n < bits {
			key = netip.PrefixFrom(addr, n).Masked().String()
		}
		keys = append(keys, key)
	}
	entries, err := storage.ReadBans(store, keys)
	if err != nil {
		return report, err
	}
	for _, key := range keys {
		entry, found := entries[key]
		if !found {
			continue
		}
		match := AddressMatch{Key: key, Kind: "exact", Pending: entry.Pending, RecordedAt: entry.RecordedAt, ExpiresAt: entry.ExpiresAt, Sources: map[string]time.Time{}, Sites: map[string]string{}}
		if key != ip {
			match.Kind = "covering"
		}
		if len(entry.Claims) == 0 {
			match.Sources["legacy"] = entry.ExpiresAt
		} else {
			for src, expiry := range entry.Claims {
				label := sourceLabel(src)
				if prev, exists := match.Sources[label]; !exists || expiry.IsZero() || (!prev.IsZero() && expiry.After(prev)) {
					match.Sources[label] = expiry
				}
			}
		}
		if a != nil {
			if fw, ok := a.Firewall.(interface {
				Evidence(string, string, bool) string
			}); ok {
				for _, site := range a.Sites {
					match.Sites[site] = fw.Evidence(site, key, addr.Is6())
				}
			}
		} else {
			for _, g := range groups {
				if slices.Contains(g.Members, key) {
					match.Sites[g.Site] = "cached " + g.UpdatedAt.UTC().Format(time.RFC3339)
				}
			}
		}
		report.Matches = append(report.Matches, match)
	}
	report.Events, err = store.ListEventsForIP(ip, limit)
	return report, err
}

func readSummary(store storage.Store, now time.Time) (*Summary, error) {
	s := new(Summary)
	if db, ok := store.(interface {
		StatusCounts(time.Time) (storage.Counts, error)
	}); ok {
		counts, err := db.StatusCounts(now)
		if err != nil {
			return nil, err
		}
		s.Counts = counts
	} else {
		bans, err := store.BanList()
		if err != nil {
			return nil, err
		}
		for _, b := range bans {
			if !b.ExpiresAt.IsZero() && !b.ExpiresAt.After(now) {
				s.Expired++
			} else {
				s.Active++
			}
			if b.Pending {
				s.Pending++
			}
		}
		groups, err := store.ListGroups()
		if err != nil {
			return nil, err
		}
		s.Groups = len(groups)
		for _, g := range groups {
			if g.UpdatedAt.After(s.LastGroupUpdate) {
				s.LastGroupUpdate = g.UpdatedAt
			}
		}
		policies, err := store.ListPolicies()
		if err != nil {
			return nil, err
		}
		s.Policies = len(policies)
	}
	var err error
	s.Bytes, err = store.SizeBytes()
	if err != nil {
		return nil, err
	}
	s.Freshness, err = store.Checkpoints()
	return s, err
}

func sourceLabel(src string) string {
	for _, prefix := range []string{"blocklist:sha256:", "abuseipdb:sha256:", "crowdsec:id:", "crowdsec:uuid:"} {
		if v, ok := strings.CutPrefix(src, prefix); ok && len(v) <= 64 && v != "" && strings.Trim(v, "0123456789abcdefABCDEF-") == "" {
			return src
		}
	}
	if src == "manual" || src == "legacy" {
		return src
	}
	return "other"
}
