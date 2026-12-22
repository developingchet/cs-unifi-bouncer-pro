package blocklist

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/feedhttp"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/logger"
	"github.com/rs/zerolog"
)

const (
	maxFeedBytes   = 16 << 20
	maxFeedEntries = 250_000
	// SourceKindAbuseIPDB gives the filtered importer its own claim namespace.
	SourceKindAbuseIPDB = "abuseipdb"
)

var (
	errPartialFeed    = errors.New("feed contains invalid entries")
	errPruningSkipped = errors.New("feed shrank sharply")
)

// Feed is one blocklist source. Include and Exclude filter entries by the
// two-letter country code a feed puts in each line's comment
// ("192.0.2.1 # CN AS4134 ..."); entries that do not pass are dropped while
// the body is read, so they are never stored or pushed to UniFi.
type Feed struct {
	URL string
	// SourceKind separates independent importers that use the same URL.
	// Empty selects the generic blocklist importer.
	SourceKind string
	Include    map[string]struct{} // non-empty: keep only these countries
	Exclude    map[string]struct{} // never keep these countries
	MaxBytes   int64               // download cap; 0 means maxFeedBytes
	// Prune releases this feed's bans that a successful fetch no longer
	// lists, instead of letting them lapse after two refresh intervals. A
	// narrowed country filter then shrinks UniFi on the first fetch.
	Prune bool
}

// PlainFeeds wraps URLs as unfiltered feeds.
func PlainFeeds(urls []string) []Feed {
	feeds := make([]Feed, len(urls))
	for i, url := range urls {
		feeds[i] = Feed{URL: url}
	}
	return feeds
}

func (f Feed) filtered() bool { return len(f.Include) > 0 || len(f.Exclude) > 0 }

// sourceKey is stable across restarts without copying URL credentials into
// logs or the ban database. The importer kind keeps a filtered feed from
// pruning claims owned by an unfiltered importer at the same URL.
func (f Feed) sourceKey() string {
	kind := f.SourceKind
	if kind == "" {
		kind = "blocklist"
	}
	return fmt.Sprintf("%s:sha256:%x", kind, sha256.Sum256([]byte(f.URL)))
}

// allows reports whether an entry tagged with country passes the filter.
// An untagged entry passes only when no include list is set.
func (f Feed) allows(country string) bool {
	if len(f.Include) > 0 {
		if _, ok := f.Include[country]; !ok {
			return false
		}
	}
	_, excluded := f.Exclude[country]
	return !excluded
}

func (f Feed) maxBytes() int64 {
	if f.MaxBytes > 0 {
		return f.MaxBytes
	}
	return maxFeedBytes
}

type Manager struct {
	feeds     []Feed
	interval  time.Duration
	claims    *banstate.Manager
	protected []*net.IPNet
	dryRun    bool
	log       zerolog.Logger
	client    *http.Client

	// maxOutage bounds how long a failing feed keeps its bans, measured from
	// its last good fetch (or from startup). Each importer tracks its own
	// source key, even if it shares a URL with another importer.
	maxOutage time.Duration
	lastGood  map[string]time.Time

	// lastSize is how many valid entries each feed listed, before country
	// filtering, the last time it was applied in full. It is the baseline the
	// shrink guard compares the next fetch with.
	lastSize     map[string]int
	checkpoints  map[string]storage.Checkpoint
	IPv6Disabled bool
	// OnRefused is called when a feed answered but its content was refused.
	OnRefused func(Refusal)

	// minPrefixV4 and minPrefixV6 are the shortest prefix lengths accepted
	// for a feed entry.
	minPrefixV4, minPrefixV6 int

	// maxCoverage is the largest share of the IPv4 address space a feed may
	// cover, in percent.
	maxCoverage int
}

// NewManager builds a manager for unfiltered feed URLs. maxOutage is how
// long an unreachable feed keeps the bans from its last good fetch; the
// daemon passes BAN_TTL.
func NewManager(urls []string, interval, maxOutage time.Duration, claims *banstate.Manager,
	protected []*net.IPNet, dryRun bool, log zerolog.Logger,
) *Manager {
	return NewFeedManager(PlainFeeds(urls), interval, maxOutage, claims, protected, dryRun, log)
}

// NewFeedManager builds a manager for feeds that may carry country filters.
func NewFeedManager(feeds []Feed, interval, maxOutage time.Duration, claims *banstate.Manager,
	protected []*net.IPNet, dryRun bool, log zerolog.Logger,
) *Manager {
	lastGood := make(map[string]time.Time, len(feeds))
	now := time.Now()
	// The client timeout covers reading the body, so a feed allowed to be
	// larger than the default gets longer to download.
	timeout := 30 * time.Second
	for _, feed := range feeds {
		lastGood[feed.sourceKey()] = now
		if feed.maxBytes() > maxFeedBytes {
			timeout = 2 * time.Minute
		}
	}
	return &Manager{
		feeds: feeds, interval: interval, claims: claims,
		protected: protected, dryRun: dryRun, log: log,
		client:    feedhttp.NewClient(timeout),
		maxOutage: maxOutage, lastGood: lastGood, lastSize: make(map[string]int, len(feeds)),
		minPrefixV4: decision.DefaultMinRangePrefixV4, minPrefixV6: decision.DefaultMinRangePrefixV6,
		maxCoverage: decision.DefaultMaxFeedCoverage,
	}
}

// SetMinPrefixes sets the shortest prefix length accepted for a feed entry,
// per address family; a shorter range is skipped. A value below the built-in
// minimum (8 for IPv4, 32 for IPv6) keeps that minimum, so a zero value from
// an unset option never relaxes the guard.
func (m *Manager) SetMinPrefixes(v4, v6 int) {
	m.minPrefixV4 = max(v4, decision.DefaultMinRangePrefixV4)
	m.minPrefixV6 = max(v6, decision.DefaultMinRangePrefixV6)
}

// SetMaxCoverage sets the largest share of the IPv4 address space, in percent,
// a feed may cover; a fetch over it fails and keeps the previous bans. A value
// outside 1 to 100 keeps the default.
func (m *Manager) SetMaxCoverage(percent int) {
	if percent < 1 || percent > 100 {
		percent = decision.DefaultMaxFeedCoverage
	}
	m.maxCoverage = percent
}

func (m *Manager) Run(ctx context.Context) {
	for _, feed := range m.feeds {
		m.log.Info().Str("url", logger.SafeHost(feed.URL)).Str("source", feed.sourceKey()).
			Msg("blocklist: feed configured")
	}
	m.registerFeedMetrics()
	m.fetchAndApply(ctx)
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.fetchAndApply(ctx)
		}
	}
}

func (m *Manager) fetchAndApply(ctx context.Context) {
	for _, feed := range m.feeds {
		if err := m.fetchFeed(ctx, feed); err != nil {
			partial := errors.Is(err, errPartialFeed) || errors.Is(err, errPruningSkipped)
			recordFeedOutcome(feed, err, partial)
			if partial {
				m.log.Warn().Err(err).Str("url", logger.SafeHost(feed.URL)).
					Msg("blocklist: feed applied without pruning")
			} else {
				m.log.Error().Err(err).Str("url", logger.SafeHost(feed.URL)).Msg("blocklist: fetch failed")
				m.reportRefusal(feed, err)
			}
			m.keepClaims(feed, partial)
			continue
		}
		recordFeedOutcome(feed, nil, false)
	}
}

// keepClaims extends the bans from a feed's last successful fetch through
// another two refresh intervals. A feed's bans lapse when a successful fetch
// no longer lists them, not because the feed was unreachable: otherwise one
// failed fetch let the whole list expire at the moment the next fetch was
// due, and a longer outage unbanned all of it. A feed without a complete
// response for longer than maxOutage stops extending claims absent from the
// valid entries, so those claims eventually expire.
func (m *Manager) keepClaims(feed Feed, partial bool) {
	if m.dryRun {
		return
	}
	display := logger.SafeHost(feed.URL)
	down := time.Since(m.lastGood[feed.sourceKey()])
	if m.maxOutage > 0 && down >= m.maxOutage {
		if partial {
			m.log.Warn().Str("url", display).Stringer("incomplete_for", down.Round(time.Minute)).
				Msg("blocklist: feed remains incomplete after BAN_TTL; claims absent from valid entries are no longer extended and will expire")
		} else {
			m.log.Error().Str("url", display).Stringer("unreachable_for", down.Round(time.Minute)).
				Msg("blocklist: feed failing for longer than BAN_TTL; its bans are no longer extended and will expire")
		}
		return
	}
	n, err := m.claims.ExtendSource(feed.sourceKey(), time.Now().Add(m.interval*2))
	if err != nil {
		m.log.Error().Err(err).Str("url", display).Msg("blocklist: could not extend bans from the last successful fetch")
		return
	}
	if n > 0 {
		m.log.Warn().Str("url", display).Int("bans", n).Msg("blocklist: keeping bans from the last successful fetch")
	}
}

// fetchFeed downloads one feed and claims its addresses. Feed URLs often
// carry an access token, so logs use the host and claim sources are opaque.
// The body is read line by line and filtered as it arrives, so a large
// country-filtered list keeps only a compact fingerprint per distinct entry
// for its pre-filter count, not the entries the filter rejects.
func (m *Manager) fetchFeed(ctx context.Context, feed Feed) (result error) {
	source := feed.sourceKey()
	if !m.dryRun {
		if m.checkpoints == nil {
			cp, err := m.claims.Checkpoints()
			if err != nil {
				return fmt.Errorf("load feed checkpoints: %w", err)
			}
			m.checkpoints = cp
			for _, f := range m.feeds {
				k := f.sourceKey()
				if c, ok := cp[k]; ok {
					if !c.At.IsZero() {
						m.lastGood[k] = c.At
						metrics.FeedLastSuccess.WithLabelValues(k).Set(float64(c.At.Unix()))
						m.lastSize[k] = c.Size
					} else if !c.FailedSince.IsZero() {
						m.lastGood[k] = c.FailedSince
					}
					if c.Failures > 0 {
						metrics.FeedFailures.WithLabelValues(k).Set(float64(c.Failures))
					}
				}
			}
		}
		defer func() {
			if result == nil || ctx.Err() != nil {
				return
			}
			c := m.checkpoints[source]
			if c.Failures == 0 {
				c.FailedSince = time.Now().UTC()
			}
			c.Failures++
			metrics.FeedFailures.WithLabelValues(source).Set(float64(c.Failures))
			m.checkpoints[source] = c
			result = errors.Join(result, m.claims.SaveCheckpoint(source, c))
		}()
	}
	url := feed.URL
	display := logger.SafeHost(url)
	limit := feed.maxBytes()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", logger.SafeURLError(err, display))
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch: %w", logger.SafeURLError(err, display))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return refuse("blocklist exceeds %d bytes", limit)
	}
	body := &countingReader{r: io.LimitReader(resp.Body, limit+1)}

	scan, err := m.scanFeed(body, feed)
	if err != nil {
		return err
	}
	if body.n > limit {
		return refuse("blocklist exceeds %d bytes", limit)
	}
	entries, seen := scan.entries, scan.seen
	skipped, filtered, invalid := scan.skipped, scan.filtered, scan.invalid
	if len(entries) == 0 && filtered == 0 {
		// An error page or truncated response served with 200 must not
		// count as "the feed now lists nothing".
		return refuse("no valid entries (%d lines skipped)", skipped)
	}
	if len(entries) == 0 {
		// Every entry was rejected by the country filter. That is far more
		// likely a mistyped code, or a feed that stopped tagging its lines,
		// than an intent to release every ban, so the previous bans stay.
		return noMatchError(feed, scan)
	}
	partial := feed.Prune && invalid > 0
	recordFeedEntries(feed, len(entries))
	if m.dryRun {
		m.log.Info().Str("url", display).Int("entries", len(entries)).Int("filtered", filtered).
			Msg("[DRY-RUN] would import blocklist")
		if partial {
			return fmt.Errorf("%w: %d invalid lines; valid entries would be applied without pruning", errPartialFeed, invalid)
		}
		return nil
	}
	previous, err := m.previousSize(feed)
	if err != nil {
		return err
	}
	shrunk := m.shrunk(source, previous, scan.valid)
	added := 0
	if len(entries) > 0 {
		expiresAt := time.Now().Add(m.interval * 2)
		added, err = m.claims.ClaimMany(ctx, entries, source, expiresAt)
		if err != nil {
			return fmt.Errorf("feed import incomplete, pruning skipped: %w", err)
		}
	}
	removed := 0
	if feed.Prune && !partial && !shrunk {
		removed, err = m.claims.ReleaseSourceExcept(ctx, source, seen)
		if err != nil {
			return fmt.Errorf("feed pruning incomplete: %w", err)
		}
	}
	event := m.log.Info().Str("url", display).Int("entries", len(entries)).Int("new", added).
		Int("skipped", skipped)
	if feed.filtered() {
		event = event.Int("filtered", filtered)
	}
	if feed.Prune {
		event = event.Int("removed", removed).Bool("pruning_skipped", partial || shrunk)
	}
	event.Msg("blocklist: fetch complete")
	if partial {
		// The response is incomplete. Keep the last fully successful fetch
		// time so repeated partial feeds cannot extend stale claims forever.
		return fmt.Errorf("%w: %d invalid lines; valid entries applied without pruning", errPartialFeed, invalid)
	}
	if shrunk {
		return fmt.Errorf("%w: feed lists %d entries, down from %d; previous bans kept", errPruningSkipped, scan.valid, previous)
	}
	c := storage.Checkpoint{At: time.Now().UTC(), Size: scan.valid}
	if err := m.claims.SaveCheckpoint(source, c); err != nil {
		return fmt.Errorf("record feed import: %w", err)
	}
	m.checkpoints[source] = c
	metrics.FeedFailures.WithLabelValues(source).Set(0)
	m.lastGood[source] = c.At
	m.lastSize[source] = scan.valid
	return nil
}

// countingReader counts the bytes read through it, so a body longer than
// the feed's cap is rejected instead of silently truncated.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// feedLineCountry returns the two-letter country code a feed puts first in
// a line's "#" comment ("192.0.2.1  # CN  AS4134 ..."), upper-cased, or ""
// when the line carries none.
func feedLineCountry(line string) string {
	i := strings.IndexByte(line, '#')
	if i < 0 {
		return ""
	}
	fields := strings.Fields(line[i+1:])
	if len(fields) == 0 || len(fields[0]) != 2 {
		return ""
	}
	code := strings.ToUpper(fields[0])
	if code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return ""
	}
	return code
}

// feedLineValue returns the address field of a feed line: the text before
// any "#" or ";" comment, up to the first whitespace. Common feeds annotate
// entries inline (Spamhaus DROP: "192.0.2.0/24 ; SBL123"), and those lines
// used to be skipped as unparseable. "" means the line holds no entry.
func feedLineValue(line string) string {
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// parseEntry canonicalises one feed line the same way CrowdSec decisions are,
// so a host prefix like 203.0.113.9/32 is stored as the bare address.
func parseEntry(s string) (ip string, ipv6 bool, ok bool) {
	canonical, _, err := decision.ParseAndSanitize(s)
	if err != nil {
		return "", false, false
	}
	return canonical, decision.IsIPv6(canonical), true
}
