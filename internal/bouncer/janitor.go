package bouncer

import (
	"context"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/rs/zerolog"
)

type Janitor struct {
	store    storage.Store
	claims   *banstate.Manager
	interval time.Duration
	log      zerolog.Logger
}

func NewJanitor(store storage.Store, claims *banstate.Manager, interval time.Duration, log zerolog.Logger) *Janitor {
	return &Janitor{store: store, claims: claims, interval: interval, log: log}
}

func (j *Janitor) Run(ctx context.Context) error {
	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()
	j.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			j.tick(ctx)
		}
	}
}

func (j *Janitor) tick(ctx context.Context) {
	now := time.Now()
	var requests []banstate.ReleaseRequest
	err := storage.WalkBans(j.store, func(ip string, entry storage.BanEntry) {
		if hasExpiredClaim(entry, now) {
			requests = append(requests, banstate.ReleaseRequest{IP: ip})
		}
	})
	if err != nil {
		j.log.Warn().Err(err).Msg("janitor: failed to list bans")
	} else {
		for len(requests) > 0 && ctx.Err() == nil {
			n := min(decisionBatchSize, len(requests))
			removed, err := j.claims.ReleaseBatch(ctx, requests[:n], true)
			if err != nil {
				j.log.Warn().Err(err).Msg("janitor: expire batch failed")
			}
			events := make([]storage.EventEntry, 0, n)
			for i, gone := range removed {
				if gone {
					events = append(events, storage.EventEntry{Action: "expire", Origin: "expired", IP: requests[i].IP, RecordedAt: now})
				}
			}
			if len(events) > 0 {
				if err := j.store.RecordEvents(events); err != nil {
					j.log.Warn().Err(err).Msg("janitor: record expiries failed")
				}
			}
			requests = requests[n:]
		}
	}
	if size, err := j.store.SizeBytes(); err == nil {
		metrics.DBSizeBytes.Set(float64(size))
	} else {
		j.log.Warn().Err(err).Msg("janitor: read db size failed")
	}
}

// hasExpiredClaim reports whether one of entry's claims has expired. A ban
// without claims, which only 1.x writes, is held until the ban expires.
func hasExpiredClaim(entry storage.BanEntry, now time.Time) bool {
	if len(entry.Claims) == 0 {
		return !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now)
	}
	for _, expiry := range entry.Claims {
		if !expiry.IsZero() && !expiry.After(now) {
			return true
		}
	}
	return false
}
