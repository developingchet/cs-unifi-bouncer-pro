package bouncer

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/lapihttp"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

const (
	// resyncHTTPTimeout bounds one full decision pull. A community blocklist
	// of ~150k decisions is tens of megabytes of JSON.
	resyncHTTPTimeout = 2 * time.Minute
	// resyncMaxBody caps the size of the decision list response. A decision
	// as the LAPI encodes it is around 200 bytes, so 64 MiB holds about
	// 300k decisions, twice a ~150k-decision community blocklist. The list is
	// decoded as it streams in, so memory follows the decoded decisions
	// rather than the body, and this keeps them well inside the 512Mi limit
	// of the example Kubernetes Deployment.
	resyncMaxBody = 64 << 20
	// resyncMaxDecisions caps the number of decisions in one response. Each
	// decoded decision costs over 100 bytes however short its JSON is, so a
	// list of near-empty objects that fits under resyncMaxBody could still
	// decode to gigabytes. The cap sits above what resyncMaxBody holds of
	// realistic decisions, so it only stops such degenerate lists.
	resyncMaxDecisions = 500_000
)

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
func (b *Bouncer) runPeriodicResync(ctx context.Context) {
	ticker := time.NewTicker(b.cfg.CrowdSecResyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := b.resync(ctx); err != nil && ctx.Err() == nil {
				b.log.Warn().Err(err).Msg("CrowdSec decision resync failed")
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
	gone := b.goneClaims(held, decisions, answered)
	claimed := make(map[string]struct{})
	err = storage.WalkBans(b.store, func(_ string, entry storage.BanEntry) {
		for source := range entry.Claims {
			claimed[source] = struct{}{}
		}
	})
	if err != nil {
		return fmt.Errorf("read ban database: %w", err)
	}
	missing := b.passingDecisions(unclaimedDecisions(decisions, claimed))
	if len(missing) == 0 && len(gone) == 0 {
		b.log.Debug().Int("decisions", len(decisions)).Msg("CrowdSec resync: nothing missing")
		return nil
	}
	// Claims are added before others are released, so an address whose
	// decision was replaced by a newer one stays banned throughout.
	if !b.handleDecisionBlock(ctx, &models.DecisionsStreamResponse{New: missing}, "resync", answered) ||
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
func (b *Bouncer) goneClaims(held map[decisionClaim]time.Time, decisions []*models.Decision, at time.Time) map[decisionClaim]time.Time {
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
		if ip, _, err := decision.ParseAndSanitize(*d.Value); err == nil {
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
func (b *Bouncer) fetchActiveDecisions(ctx context.Context) ([]*models.Decision, time.Time, error) {
	query := url.Values{}
	lapihttp.SetAllDecisions(query)
	endpoint := strings.TrimRight(b.cfg.CrowdSecLAPIURL, "/") + "/v1/decisions?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("build decision list request: %w", err)
	}
	req.Header.Set("X-Api-Key", b.cfg.CrowdSecLAPIKey)
	req.Header.Set("User-Agent", lapihttp.UserAgent(BinaryVersion))

	resp, err := b.lapiResyncHTTP.Do(req)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("list decisions: %w", err)
	}
	answered := time.Now()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("list decisions: LAPI returned %s", resp.Status)
	}
	decisions, err := decodeDecisions(resp.Body)
	return decisions, answered, err
}

var errDecisionListTooLarge = errors.New("decision list too large")

// cappedReader fails once more than max bytes have been read, so an oversized
// body is an error rather than a silently truncated list.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, errDecisionListTooLarge
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n, errDecisionListTooLarge
	}
	return n, err
}

// decodeDecisions parses a decision list one element at a time, so the raw
// JSON is never held in memory next to the decoded decisions. The LAPI answers
// "null" when there are no active decisions. A body over resyncMaxBody, a list
// of more than resyncMaxDecisions, or anything after the list is an error.
func decodeDecisions(r io.Reader) ([]*models.Decision, error) {
	dec := json.NewDecoder(&cappedReader{r: r, left: resyncMaxBody})
	decisions, err := decodeDecisionList(dec)
	if err == nil {
		err = expectEOF(dec)
	}
	if errors.Is(err, errDecisionListTooLarge) {
		return nil, fmt.Errorf("decision list exceeds %d MiB", resyncMaxBody>>20)
	}
	if err != nil {
		return nil, fmt.Errorf("decode decision list: %w", err)
	}
	return decisions, nil
}

// expectEOF fails unless only whitespace follows the decoded value. A
// response with data after the list is malformed and is not applied.
func expectEOF(dec *json.Decoder) error {
	_, err := dec.Token()
	switch {
	case err == io.EOF:
		return nil
	case err != nil:
		return err
	default:
		return errors.New("unexpected data after the decision list")
	}
}

func decodeDecisionList(dec *json.Decoder) ([]*models.Decision, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("expected a JSON array, got %v", tok)
	}
	var decisions []*models.Decision
	for dec.More() {
		if len(decisions) == resyncMaxDecisions {
			return nil, fmt.Errorf("decision list has more than %d decisions", resyncMaxDecisions)
		}
		var d models.Decision
		if err := dec.Decode(&d); err != nil {
			return nil, err
		}
		decisions = append(decisions, &d)
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return nil, err
	}
	return decisions, nil
}

// passingDecisions drops the decisions the filter pipeline rejects. A
// rejected decision never gets a claim, so it is unclaimed on every resync;
// the rejected sources are remembered so each is filtered (and counted in
// decisions_filtered_total) once rather than once per resync. The set is
// rebuilt from each run's input, so it never outgrows the active list. A
// decision whose ban has served its duration override is dropped as well.
func (b *Bouncer) passingDecisions(unclaimed []*models.Decision) []*models.Decision {
	now := time.Now()
	rejected := make(map[string]struct{}, len(b.resyncRejected))
	var passing []*models.Decision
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

// unclaimedDecisions returns the decisions whose source has no claim yet.
func unclaimedDecisions(decisions []*models.Decision, claimed map[string]struct{}) []*models.Decision {
	var missing []*models.Decision
	for _, d := range decisions {
		if d == nil {
			continue
		}
		source := decisionSource(d)
		if source == "" {
			continue
		}
		if _, ok := claimed[source]; !ok {
			missing = append(missing, d)
		}
	}
	return missing
}
