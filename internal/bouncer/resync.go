package bouncer

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

// resyncTimeout bounds one full decision pull. A community blocklist of ~150k
// decisions is tens of megabytes of JSON.
const resyncTimeout = 2 * time.Minute

// lostAnswerDelay is the wait from a lost stream answer to the resync that
// makes up for it. It doubles with every failed attempt, up to the resync
// interval, because a LAPI that keeps breaking off is not helped by requests
// for its full list.
var lostAnswerDelay = 30 * time.Second

// The LAPI stream only returns decisions created after the bouncer's last
// pull, and it compares a sub-second cursor with a created_at stored in whole
// seconds. A decision created in the same second as a pull is therefore
// never streamed until the bouncer restarts. runPeriodicResync closes that
// gap by re-reading every active decision (GET /v1/decisions) and applying the
// ones the ban database has no claim for.
//
// The same request can hide deletions from the stream: it moves the bouncer's
// last pull time, from which the LAPI works out which decisions ended since
// the previous poll. The resync therefore also releases the claims of
// decisions the list no longer holds.
//
// A stream answer that broke off may have held changes the LAPI does not
// repeat, so it is followed by a resync of its own.
func (b *Bouncer) runPeriodicResync(ctx context.Context) {
	ticker := time.NewTicker(b.cfg.CrowdSecResyncInterval)
	defer ticker.Stop()
	var recovery <-chan time.Time // set while a lost answer waits for its resync
	delay := lostAnswerDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.answerLost:
			if recovery == nil {
				recovery = time.After(delay)
			}
			continue
		case <-ticker.C:
		case <-recovery:
		}
		err := b.resync(ctx)
		switch {
		case err == nil:
			recovery, delay = nil, lostAnswerDelay
		case ctx.Err() != nil:
			return
		default:
			b.log.Warn().Err(err).Msg("CrowdSec decision resync failed")
			if recovery != nil {
				delay = min(2*delay, b.cfg.CrowdSecResyncInterval)
				recovery = time.After(delay)
			}
		}
	}
}

// resync brings the claims of CrowdSec decisions in line with the LAPI's list
// of active decisions: it claims the listed ones that have no claim and
// releases the claims whose decision is gone. A list that could not be read in
// full changes nothing.
func (b *Bouncer) resync(ctx context.Context) error {
	start := time.Now()
	b.resyncDeleted.begin()
	defer b.resyncDeleted.end()
	b.shortOverrides.forgetEnded(start)
	// The claims are read before the list is requested: one the stream adds
	// meanwhile may belong to a decision newer than the list.
	held, err := b.decisionClaims(start)
	if err != nil {
		return err
	}
	decisions, answered, err := b.fetchActiveDecisions(ctx)
	if err != nil {
		return err
	}
	b.report(decisions, answered, true)
	candidates := unheldDecisions(decisions, held)
	gone := b.goneClaims(held, decisions, answered)
	// held is from before the list was requested, so the few decisions it
	// lacks are looked up again.
	missing, err := b.unclaimedDecisions(candidates)
	if err != nil {
		return err
	}
	missing = b.passingDecisions(missing)
	if len(missing) == 0 && len(gone) == 0 {
		b.log.Debug().Int("decisions", len(decisions)).Msg("CrowdSec resync: nothing missing")
		return nil
	}
	// Claims are added before others are released, so an address whose
	// decision was replaced by a newer one stays banned throughout.
	if !b.handleDecisionBlock(ctx, &decision.StreamResponse{New: missing}, "resync", answered) ||
		!b.releaseClaims(ctx, gone, answered) {
		return fmt.Errorf("incomplete decision resync")
	}
	if err := b.fwMgr.SyncDirty(ctx, b.cfg.UnifiSites); err != nil {
		return fmt.Errorf("flush resync: %w", err)
	}
	b.log.Info().
		Int("decisions", len(decisions)).
		Int("recovered", len(missing)).
		Int("released", len(gone)).
		Stringer("elapsed", time.Since(start).Round(time.Millisecond)).
		Msg("CrowdSec resync applied changes the stream missed")
	return nil
}

// decisionClaim is a claim a CrowdSec decision holds on an address.
type decisionClaim struct{ ip, source string }

// decisionClaims returns the unexpired claims of CrowdSec decisions, each with
// the end of its decision if a duration override lets the claim outlive it. A
// claim identified by UUID only is left out: the decision list of some LAPI
// releases carries no UUIDs.
func (b *Bouncer) decisionClaims(now time.Time) (map[decisionClaim]time.Time, error) {
	held := make(map[decisionClaim]time.Time)
	err := storage.WalkBans(b.store, func(ip string, entry storage.BanEntry) {
		for source, expiry := range entry.Claims {
			expired := !expiry.IsZero() && !expiry.After(now)
			if strings.HasPrefix(source, decisionIDPrefix) && !expired {
				held[decisionClaim{ip, source}] = entry.DecisionEnds[source]
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("read ban database: %w", err)
	}
	return held, nil
}

// goneClaims removes from held the claims of the decisions listed at the given
// time and those that outlive a decision that has run its course by then. It
// returns the rest, which end with their decision. It returns none when the
// list cannot vouch for that: when an entry cannot be matched to a claim, or
// when the list is empty for the first time while claims are held, which may
// be a LAPI that has just lost its database rather than one without decisions.
func (b *Bouncer) goneClaims(held map[decisionClaim]time.Time, decisions []*decision.Decision, at time.Time) map[decisionClaim]time.Time {
	maps.DeleteFunc(held, func(_ decisionClaim, end time.Time) bool { return banstate.RanOut(end, at) })
	wasEmpty := b.resyncEmpty
	b.resyncEmpty = len(decisions) == 0 && len(held) > 0
	if b.resyncEmpty && !wasEmpty {
		b.log.Warn().Int("claims", len(held)).
			Msg("CrowdSec lists no active decision; bans are kept until the next resync confirms it")
		return nil
	}
	for _, d := range decisions {
		if d == nil || d.ID == 0 || d.Value == nil {
			b.log.Warn().Msg("CrowdSec decision list has an entry without ID or value; no ban is released")
			return nil
		}
		// A value that does not parse was never banned.
		if ip, ok := decisionAddress(d); ok {
			delete(held, decisionClaim{ip, decisionSource(d)})
		}
	}
	return held
}

// releaseClaims releases the claims of decisions the LAPI no longer listed at
// the given time. It reports false when ctx ended or a release failed.
func (b *Bouncer) releaseClaims(ctx context.Context, claims map[decisionClaim]time.Time, at time.Time) bool {
	batch := make([]SyncJob, 0, min(len(claims), decisionBatchSize))
	// Address order keeps the database pages each batch rewrites together.
	ordered := slices.SortedFunc(maps.Keys(claims), func(x, y decisionClaim) int {
		return cmp.Or(strings.Compare(x.ip, y.ip), strings.Compare(x.source, y.source))
	})
	for _, claim := range ordered {
		batch = append(batch, SyncJob{Resync: true, Action: "delete", IP: claim.ip, Source: claim.source, EndedAt: at})
		if len(batch) == decisionBatchSize {
			if ctx.Err() != nil || !b.runJobs(ctx, batch) {
				return false
			}
			batch = batch[:0]
		}
		metrics.DecisionsProcessed.WithLabelValues("unban", "resync").Inc()
	}
	return ctx.Err() == nil && b.runJobs(ctx, batch)
}

// fetchActiveDecisions reads every active decision from the LAPI. It also
// returns when the LAPI answered, which the remaining durations count from.
func (b *Bouncer) fetchActiveDecisions(ctx context.Context) ([]*decision.Decision, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, resyncTimeout)
	defer cancel()
	body, answered, err := b.getDecisions(ctx, "/v1/decisions", url.Values{})
	if err != nil {
		return nil, time.Time{}, err
	}
	defer body.Close()
	decisions, err := decodeDecisions(body, resyncLimits)
	return decisions, answered, err
}

// passingDecisions drops the decisions the filter pipeline rejects. A
// rejected decision never gets a claim, so it is unclaimed on every resync;
// the rejected sources are remembered so each is filtered (and counted in
// decisions_filtered_total) once rather than once per resync. The set is
// rebuilt from each run's input, so it never outgrows the active list. A
// decision whose ban has served its duration override is dropped as well.
func (b *Bouncer) passingDecisions(unclaimed []*decision.Decision) []*decision.Decision {
	now := time.Now()
	rejected := make(map[string]struct{}, len(b.resyncRejected))
	var passing []*decision.Decision
	for _, d := range unclaimed {
		source := decisionSource(d)
		if _, seen := b.resyncRejected[source]; seen {
			rejected[source] = struct{}{}
			continue
		}
		if b.shortOverrides.ranOut(source, now) {
			continue
		}
		res := decision.Filter(d, b.filterCfg, b.log)
		if !res.Passed || (res.IPv6 && !b.cfg.FirewallEnableIPv6) {
			rejected[source] = struct{}{}
			continue
		}
		passing = append(passing, d)
	}
	b.resyncRejected = rejected
	return passing
}

// unheldDecisions returns the decisions without a claim in held. Those without
// an ID or UUID cannot hold one and are left out.
func unheldDecisions(decisions []*decision.Decision, held map[decisionClaim]time.Time) []*decision.Decision {
	var unheld []*decision.Decision
	for _, d := range decisions {
		if d == nil || decisionSource(d) == "" {
			continue
		}
		if ip, ok := decisionAddress(d); ok {
			if _, claimed := held[decisionClaim{ip, decisionSource(d)}]; claimed {
				continue
			}
		}
		unheld = append(unheld, d)
	}
	return unheld
}

// unclaimedDecisions returns the decisions that hold no claim in the ban
// database, expired claims included.
func (b *Bouncer) unclaimedDecisions(decisions []*decision.Decision) ([]*decision.Decision, error) {
	addresses := make([]string, 0, len(decisions))
	for _, d := range decisions {
		if ip, ok := decisionAddress(d); ok {
			addresses = append(addresses, ip)
		}
	}
	stored, err := storage.ReadBans(b.store, addresses)
	if err != nil {
		return nil, fmt.Errorf("read ban database: %w", err)
	}
	var missing []*decision.Decision
	for _, d := range decisions {
		if ip, ok := decisionAddress(d); ok {
			if _, claimed := stored[ip].Claims[decisionSource(d)]; claimed {
				continue
			}
		}
		missing = append(missing, d)
	}
	return missing, nil
}

// decisionAddress returns the address of d as the ban database keys it, or
// false when d has none that could be banned.
func decisionAddress(d *decision.Decision) (string, bool) {
	if d.Value == nil {
		return "", false
	}
	ip, _, err := decision.ParseAndSanitize(*d.Value)
	return ip, err == nil
}
