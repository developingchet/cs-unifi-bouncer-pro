package banstate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

// ReleaseRequest names a claim to drop.
type ReleaseRequest struct {
	IP, Source string
	// EndedAt is when CrowdSec ended the decision behind the claim. A claim
	// that is meant to outlive its decision is kept when the decision simply
	// ran out, and dropped when it was ended early. The zero time drops the
	// claim in either case.
	EndedAt time.Time
}

// ReleaseBatch returns one result per input. Expiry work rechecks the current
// record under the claim lock so a concurrent renewal survives an old scan.
func (m *Manager) ReleaseBatch(ctx context.Context, requests []ReleaseRequest, expire bool) ([]bool, error) {
	removed := make([]bool, len(requests))
	if m.dryRun {
		return removed, nil
	}
	for i := 0; i < len(requests); i += claimChunkSize {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		end := min(i+claimChunkSize, len(requests))
		if err := m.releaseChunk(ctx, requests[i:end], expire, removed[i:end]); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func (m *Manager) releaseChunk(ctx context.Context, reqs []ReleaseRequest, expire bool, removed []bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	keys := make([]string, len(reqs))
	for i, r := range reqs {
		if !expire && r.Source == "" {
			return errSourceRequired
		}
		keys[i] = r.IP
	}
	stored, err := storage.ReadBans(m.store, keys)
	if err != nil {
		return fmt.Errorf("read bans for release: %w", err)
	}
	puts := make(map[string]storage.BanEntry)
	indices := make(map[string]int, len(stored))
	deletes := make([]string, 0, len(stored))
	for i, r := range reqs {
		if _, gone := indices[r.IP]; gone {
			continue
		}
		entry, ok := puts[r.IP]
		if !ok {
			entry, ok = stored[r.IP]
			if !ok {
				continue
			}
			entry.Claims = claimsFor(entry)
		}
		if expire {
			if len(entry.Claims) == 0 {
				entry.Claims[LegacyClaim] = entry.ExpiresAt
			}
			before := len(entry.Claims)
			for k, t := range entry.Claims {
				if !t.IsZero() && !t.After(now) {
					delete(entry.Claims, k)
				}
			}
			if before == len(entry.Claims) {
				continue
			}
		} else {
			if _, held := entry.Claims[r.Source]; !held || Outlives(entry, r.Source, r.EndedAt) {
				continue
			}
			delete(entry.Claims, r.Source)
		}
		entry.DecisionEnds = decisionEndsFor(entry)
		if !active(entry.Claims, now) {
			indices[r.IP] = i
			deletes = append(deletes, r.IP)
			delete(puts, r.IP)
			continue
		}
		entry.ExpiresAt = latestExpiry(entry.Claims)
		puts[r.IP] = entry
	}
	if len(puts) == 0 && len(deletes) == 0 {
		return nil
	}
	// Leave the previous desired membership intact on a failed transaction.
	families := make([]bool, len(deletes))
	for i, ip := range deletes {
		families[i] = stored[ip].IPv6
	}
	restore := func(n int, err error) error {
		for i, ip := range deletes[:n] {
			err = errors.Join(err, m.apply(context.WithoutCancel(ctx), ip, families[i], true))
		}
		return err
	}
	var partial error
	successful := 0
	for i, ip := range deletes {
		if err := m.apply(ctx, ip, families[i], false); err != nil {
			if !expire {
				return restore(i+1, err)
			}
			partial = errors.Join(partial, err, m.apply(context.WithoutCancel(ctx), ip, families[i], true))
			delete(indices, ip)
			continue
		}
		deletes[successful] = ip
		families[successful] = families[i]
		successful++
	}
	deletes = deletes[:successful]
	if err := m.store.BanUpdate(puts, deletes); err != nil {
		return restore(len(deletes), fmt.Errorf("release bans: %w", err))
	}
	for _, idx := range indices {
		removed[idx] = true
	}
	return partial
}
