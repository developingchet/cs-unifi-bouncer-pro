package abuseipdb

import (
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

// dryRun logs the reports that would be sent. It keeps its state in memory, so
// the first snapshot after every start is a baseline, and it does not apply the
// daily limit. Only the Run goroutine calls record and prune.
type dryRun struct {
	log          zerolog.Logger
	handled      map[string]time.Time     // decision key -> time to forget it
	cooldowns    map[netip.Addr]time.Time // address -> end of its cooldown
	baselineDone atomic.Bool
}

func newDryRun(log zerolog.Logger) *dryRun {
	return &dryRun{log: log, handled: map[string]time.Time{}, cooldowns: map[netip.Addr]time.Time{}}
}

func (d *dryRun) record(b block) {
	baseline := b.snapshot && !d.baselineDone.Load()
	for _, c := range b.candidates {
		if _, ok := d.handled[c.key]; ok {
			continue
		}
		d.handled[c.key] = forgetAt(c, b.at)
		if baseline {
			continue
		}
		if c.skip != "" {
			skippedTotal.WithLabelValues(c.skip).Inc()
			continue
		}
		if d.cooldowns[c.addr].After(b.at) {
			skippedTotal.WithLabelValues(skipCooldown).Inc()
			continue
		}
		d.cooldowns[c.addr] = b.at.Add(cooldown)
		reportsTotal.WithLabelValues(string(resultDryRun)).Inc()

		categories := MapScenario(c.scenario)
		names := make([]string, len(categories))
		for i, id := range categories {
			names[i] = CategoryName[id]
		}
		d.log.Info().
			Stringer("ip", c.addr).
			Str("categories", formatCategories(categories)).
			Str("category_names", strings.Join(names, ", ")).
			Str("comment", reportComment(c.scenario)).
			Msg("dry run: would report to AbuseIPDB")
	}
	if baseline {
		d.baselineDone.Store(true)
		d.log.Info().Int("decisions", len(b.candidates)).Msg("dry run: existing local bans are not reported to AbuseIPDB")
	}
}

func (d *dryRun) prune(now time.Time) {
	for key, end := range d.handled {
		if !end.After(now) {
			delete(d.handled, key)
		}
	}
	for addr, end := range d.cooldowns {
		if !end.After(now) {
			delete(d.cooldowns, addr)
		}
	}
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
