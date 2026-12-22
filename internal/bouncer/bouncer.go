package bouncer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/firewall"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/lapihttp"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"
)

// BinaryVersion is set at startup from the -X main.Version ldflags value.
var BinaryVersion = "dev"

// Bouncer wires together the CrowdSec stream, filter pipeline, and firewall manager.
type Bouncer struct {
	cfg       *config.Config
	ctrl      controller.Controller
	store     storage.Store
	fwMgr     firewall.Manager
	handler   JobHandler
	filterCfg decision.FilterConfig
	log       zerolog.Logger
	streamBnc *csbouncer.StreamBouncer
	// lapiResyncHTTP has a longer timeout for the full decision list.
	lapiResyncHTTP *http.Client
	// resyncRejected holds the sources of decisions the filter rejected on
	// the last resync. Only the resync goroutine touches it.
	resyncRejected map[string]struct{}
	// resyncEmpty is set when the last resync found no active decision while
	// claims were held. Only the resync goroutine touches it.
	resyncEmpty bool
	// resyncDeleted tracks stream deletions that race with a resync.
	resyncDeleted resyncDeletions
	// shortOverrides keeps the resync from repeating bans that have served
	// their duration override.
	shortOverrides shortOverrides
	recorder       MetricsRecorder
	limiter        *rate.Limiter // nil when rate limiting is disabled
	// onStartupSynced callbacks run once, in order, after the first decision batch is applied.
	onStartupSynced []func()
	startupDurable  atomic.Bool
	startupOnce     sync.Once
	OnDegraded      func(bool)
}

// OnStartupSynced registers fn to run once, after the first decision batch
// from the LAPI has been applied. Until then the ban database may be missing
// bans (a fresh or lost volume), so anything that removes IPs the database
// does not know about must wait for it. Call before Run.
func (b *Bouncer) OnStartupSynced(fn func()) {
	b.onStartupSynced = append(b.onStartupSynced, fn)
}

// New constructs a fully wired Bouncer.
func New(cfg *config.Config, ctrl controller.Controller, store storage.Store,
	fwMgr firewall.Manager, claims *banstate.Manager, recorder MetricsRecorder, log zerolog.Logger) (*Bouncer, error) {

	whitelist, err := decision.ParseWhitelist(cfg.BlockWhitelist)
	if err != nil {
		return nil, fmt.Errorf("parse whitelist: %w", err)
	}

	filterCfg := decision.NewFilterConfig()
	filterCfg.BlockScenarioExclude = cfg.BlockScenarioExclude
	filterCfg.AllowedOrigins = cfg.CrowdSecOrigins
	filterCfg.Whitelist = whitelist
	filterCfg.MinBanDuration = cfg.BlockMinDuration
	filterCfg.ScenarioDurationMap = cfg.BlockScenarioDurationMap
	if len(cfg.BlockDecisionTypes) > 0 {
		filterCfg.BanTypes = cfg.BlockDecisionTypes
	}

	resyncClient, err := lapihttp.NewClient(cfg.CrowdSecLAPIVerifyTLS, cfg.CrowdSecLAPICACert, resyncHTTPTimeout)
	if err != nil {
		return nil, fmt.Errorf("configure LAPI resync client: %w", err)
	}

	// StreamBouncer.TickerInterval is a string like "30s"
	tickerStr := cfg.CrowdSecPollInterval.String()
	skipVerify := !cfg.CrowdSecLAPIVerifyTLS
	streamBnc := &csbouncer.StreamBouncer{
		APIKey:              cfg.CrowdSecLAPIKey,
		APIUrl:              cfg.CrowdSecLAPIURL,
		CAPath:              cfg.CrowdSecLAPICACert,
		TickerInterval:      tickerStr,
		InsecureSkipVerify:  &skipVerify,
		UserAgent:           lapihttp.UserAgent(BinaryVersion),
		RetryInitialConnect: true,
	}

	b := &Bouncer{
		cfg:   cfg,
		ctrl:  ctrl,
		store: store,
		fwMgr: fwMgr,

		filterCfg: filterCfg,
		log:       log,
		streamBnc: streamBnc,
		recorder:  recorder,

		lapiResyncHTTP: resyncClient,
	}
	b.handler = makeJobHandler(store, claims, cfg, recorder, log, &b.resyncDeleted)
	if cfg.DecisionRateLimit > 0 {
		b.limiter = rate.NewLimiter(rate.Limit(cfg.DecisionRateLimit), cfg.DecisionBurstSize)
	}
	return b, nil
}

// Run starts all goroutines and blocks until ctx is cancelled or a fatal error occurs.
func (b *Bouncer) Run(ctx context.Context) error {
	if err := b.initStream(); err != nil {
		return err
	}

	g, gctx := errgroup.WithContext(ctx)

	// CrowdSec stream processor
	g.Go(func() error {
		return b.processStream(gctx)
	})

	// Periodic sync ticker: retries any dirty shards that failed to flush
	// after a decision block. Only launched when SyncInterval > 0.
	if b.cfg.SyncInterval > 0 {
		g.Go(func() error {
			b.runPeriodicSync(gctx)
			return nil
		})
	}

	// Periodic full decision re-read: recovers bans the stream skipped.
	// Dry-run records no claims, so every decision would look missing.
	if b.cfg.CrowdSecResyncInterval > 0 && !b.cfg.DryRun {
		g.Go(func() error {
			b.runPeriodicResync(gctx)
			return nil
		})
	}

	// Prometheus metrics server
	if b.cfg.MetricsEnabled {
		g.Go(func() error {
			return b.serveMetrics(gctx)
		})
	}

	if err := g.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// initStream prepares the LAPI stream client. The LAPI is asked for every
// decision, not only the longest per address: the filters may reject the
// longest one and accept another, and each decision holds its own claim, which
// only a report of its own deletion releases.
func (b *Bouncer) initStream() error {
	if err := b.streamBnc.Init(); err != nil {
		return fmt.Errorf("init CrowdSec stream: %w", err)
	}
	client := b.streamBnc.APIClient.GetClient()
	// The library's transport adds the API key to every request it sends, so a
	// followed redirect would hand the key to whatever host it names.
	client.CheckRedirect = lapihttp.RefuseRedirect
	client.Transport = lapihttp.StreamAllDecisions(client.Transport)
	return nil
}

// runPeriodicSync fires SyncDirty at every SyncInterval tick to retry any
// shards that failed to flush after a decision block.
func (b *Bouncer) runPeriodicSync(ctx context.Context) {
	ticker := time.NewTicker(b.cfg.SyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := b.fwMgr.SyncDirty(ctx, b.cfg.UnifiSites)
			if err == nil {
				if b.OnDegraded != nil {
					b.OnDegraded(false)
				}
				if b.startupDurable.Load() {
					b.completeStartupSync()
				}
				continue
			}
			if !errors.Is(err, firewall.ErrSyncDeferred) {
				if b.OnDegraded != nil {
					b.OnDegraded(true)
				}
				b.log.Warn().Err(err).Msg("periodic SyncDirty failed")
			}
		}
	}
}

func (b *Bouncer) completeStartupSync() {
	b.startupOnce.Do(func() {
		b.log.Info().Msg("startup stream batch synced to UniFi")
		for _, fn := range b.onStartupSynced {
			fn()
		}
	})
}

// processStream reads decisions from the CrowdSec LAPI and processes them directly.
// After every decision block it calls SyncDirty to flush in-memory dirty shards to
// the UniFi API. The first flush is logged at Info as the startup sync boundary.
func (b *Bouncer) processStream(ctx context.Context) error {
	runErr := make(chan error, 1)
	child, cancel := context.WithCancel(ctx)
	blocks := make(chan decisionBlock)
	stopped := make(chan struct{})
	go func() { defer close(stopped); runErr <- b.pollStream(child, blocks) }()
	err := b.consumeStream(child, blocks, runErr)
	cancel()
	<-stopped
	return err
}

// consumeStream applies decision blocks until ctx ends or the stream fails.
func (b *Bouncer) consumeStream(ctx context.Context, stream <-chan decisionBlock, runErr <-chan error) error {
	durable := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-runErr:
			return streamResult(ctx, err)
		case block, ok := <-stream:
			if !ok {
				select {
				case <-ctx.Done():
					return nil
				default:
					// The stream is closed immediately before its error is sent.
					return streamError(<-runErr)
				}
			}
			if block.decisions == nil {
				continue
			}
			if !durable && !b.cfg.DryRun {
				if err := b.store.SaveCheckpoint(storage.StartupKey, storage.Checkpoint{}); err != nil {
					return fmt.Errorf("begin startup snapshot: %w", err)
				}
			}
			complete := b.handleDecisionBlock(ctx, block.decisions, "stream", block.at)
			if !complete {
				// A persistence failure or shutdown can cut a block short. The callbacks
				// assume every active decision has been applied, so after a
				// cut-short first block they wait for the next start.
				if err := ctx.Err(); err == nil {
					return fmt.Errorf("decision block cut short while the stream was still running, restart required for full replay")
				}
				return nil
			}
			if !durable {
				if !b.cfg.DryRun {
					if err := b.store.SaveCheckpoint(storage.StartupKey, storage.Checkpoint{At: time.Now().UTC()}); err != nil {
						return fmt.Errorf("complete startup snapshot: %w", err)
					}
					metrics.StartupSnapshot.SetToCurrentTime()
				}
				durable = true
				b.startupDurable.Store(true)
			}
			metrics.StreamPull.SetToCurrentTime()
			if !b.cfg.DryRun {
				if err := b.store.SaveCheckpoint("stream", storage.Checkpoint{At: time.Now().UTC()}); err != nil {
					b.log.Warn().Err(err).Msg("save stream timestamp")
				}
			}
			if err := b.fwMgr.SyncDirty(ctx, b.cfg.UnifiSites); err != nil {
				if b.OnDegraded != nil {
					b.OnDegraded(true)
				}
				b.log.Warn().Err(err).Msg("decision writes pending, retrying on next poll")
				continue
			}
			if b.OnDegraded != nil {
				b.OnDegraded(false)
			}
			b.completeStartupSync()
		}
	}
}

func streamResult(ctx context.Context, err error) error {
	select {
	case <-ctx.Done():
		return nil
	default:
	}
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return streamError(err)
}

func streamError(err error) error {
	if err == nil {
		return fmt.Errorf("CrowdSec stream closed")
	}
	return fmt.Errorf("CrowdSec stream closed: %w", err)
}

// decisionBatchSize is the most decisions handed to the job handler at once.
// It matches the ban manager's claim chunk, so each batch of bans costs two
// ban-database transactions and one history write.
const decisionBatchSize = 500

// handleDecisionBlock applies one batch of decisions, new ones before
// deleted ones, in batches of up to decisionBatchSize. source labels the
// decisions_processed metric: "stream" for the LAPI stream, "resync" for the
// periodic full pull. at is when the LAPI reported the decisions, which their
// remaining durations count from. It reports false when ctx ended before every
// decision of the block was admitted.
func (b *Bouncer) handleDecisionBlock(ctx context.Context, decisions *models.DecisionsStreamResponse, source string, at time.Time) (complete bool) {
	if decisions == nil {
		b.log.Warn().Msg("ignoring empty CrowdSec decision block")
		return true
	}
	// The LAPI lists decisions by age. In address order each batch touches
	// neighbouring records, which rewrites far fewer database pages. Decisions
	// on one address keep their order.
	bans := slices.Clone(decisions.New)
	slices.SortStableFunc(bans, func(x, y *models.Decision) int {
		return strings.Compare(decisionValue(x), decisionValue(y))
	})
	batch := make([]SyncJob, 0, min(len(decisions.New)+len(decisions.Deleted), decisionBatchSize))
	defer func() {
		// Decisions taken before a cancellation are still applied, as they
		// were accepted from the stream; the work is in memory and the ban
		// database only.
		complete = b.runJobs(context.WithoutCancel(ctx), batch) && complete
	}()
	for _, list := range []struct {
		action    string
		decisions []*models.Decision
	}{{"ban", bans}, {"delete", decisions.Deleted}} {
		for _, d := range list.decisions {
			job, ok := b.decisionJob(d, list.action, source, at)
			if !ok {
				continue
			}
			// Only bans are paced. A deletion changes nothing on the
			// controller until the next flush, and the first block of a
			// stream carries every expired decision the LAPI still holds,
			// which would otherwise hold readiness back for half a second
			// each at two decisions a second.
			if list.action == "ban" && !b.admit(ctx, &batch) {
				return false
			}
			if job.Action == "ban" {
				job.ReceivedAt = time.Now()
			}
			batch = append(batch, job)
			if len(batch) == decisionBatchSize {
				ok := b.runJobs(ctx, batch)
				batch = batch[:0]
				if !ok {
					return false
				}
			}
		}
	}
	return true
}

// admit waits for the rate limiter, when one is configured, before a ban.
// When it is out of tokens, the batch collected so far is applied before
// waiting, so a limited stream still applies each decision as it is
// admitted. It returns false when ctx ends while waiting.
func (b *Bouncer) admit(ctx context.Context, batch *[]SyncJob) bool {
	if b.limiter == nil {
		return true
	}
	if len(*batch) > 0 && b.limiter.Tokens() < 1 {
		ok := b.runJobs(ctx, *batch)
		*batch = (*batch)[:0]
		if !ok {
			return false
		}
	}
	return b.limiter.Wait(ctx) == nil
}

// runJobs hands jobs to the job handler and logs the ones that failed.
func (b *Bouncer) runJobs(ctx context.Context, jobs []SyncJob) bool {
	ok := true
	if len(jobs) == 0 {
		return true
	}
	metrics.DecisionsInFlight.Add(float64(len(jobs)))
	errs := b.handler(ctx, jobs)
	metrics.DecisionsInFlight.Sub(float64(len(jobs)))
	for i, err := range errs {
		if err != nil {
			ok = false
			b.log.Error().Err(err).Str("ip", jobs[i].IP).Str("action", jobs[i].Action).Msg("failed to apply decision")
		}
	}
	return ok
}

// decisionJob filters d, which the LAPI reported at the given time, and builds
// its job. It reports false for a decision that is filtered out or must be
// skipped.
func (b *Bouncer) decisionJob(d *models.Decision, action, source string, at time.Time) (SyncJob, bool) {
	filter := decision.Filter
	if action == "delete" {
		filter = decision.FilterDeleted
	}
	result := filter(d, b.filterCfg, b.log)
	if !result.Passed {
		return SyncJob{}, false
	}
	if action == "ban" && result.IPv6 && !b.cfg.FirewallEnableIPv6 {
		return SyncJob{}, false
	}
	decisionID := decisionSource(d)
	if decisionID == "" {
		b.log.Warn().Str("ip", result.Value).Str("action", action).Msg("skipping CrowdSec decision without ID or UUID")
		return SyncJob{}, false
	}
	if action == "delete" {
		b.resyncDeleted.noteDeleted(decisionID)
	} else if source == "resync" && b.resyncDeleted.wasDeleted(decisionID) {
		b.log.Debug().Str("ip", result.Value).Msg("skipping resync decision deleted since the resync started")
		return SyncJob{}, false
	}
	metricAction := "ban"
	if action == "delete" {
		metricAction = "unban"
	}
	metrics.DecisionsProcessed.WithLabelValues(metricAction, source).Inc()

	job := SyncJob{
		Resync:   source == "resync",
		Action:   action,
		Source:   decisionID,
		IP:       result.Value,
		IPv6:     result.IPv6,
		Scenario: deref(d.Scenario),
	}
	if action == "ban" {
		job.ExpiresAt = expiresAt(result.Duration)
		job.DurationOverride = result.DurationOverride
		job.Origin = deref(d.Origin)
		job.RemediationType = deref(d.Type)
		if result.DurationOverride && result.DecisionDuration > 0 {
			job.DecisionEnd = at.Add(result.DecisionDuration)
			if b.cfg.CrowdSecResyncInterval > 0 && job.ExpiresAt.Before(job.DecisionEnd) {
				b.shortOverrides.note(decisionID, job.ExpiresAt, job.DecisionEnd)
			}
		}
	} else if deref(d.Duration) != "" {
		job.EndedAt = at.Add(result.DecisionDuration)
	}
	return job, true
}

// decisionValue returns the address of d, or "" for an entry without one.
func decisionValue(d *models.Decision) string {
	if d == nil {
		return ""
	}
	return deref(d.Value)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// decisionIDPrefix starts the claim source of a decision with a LAPI ID.
const decisionIDPrefix = "crowdsec:id:"

func decisionSource(d *models.Decision) string {
	if d.ID != 0 {
		return decisionIDPrefix + strconv.FormatInt(d.ID, 10)
	}
	if d.UUID != "" {
		return "crowdsec:uuid:" + d.UUID
	}
	return ""
}

// newMetricsServer builds the Prometheus HTTP server. The timeouts match the
// health server so a stalled or slow client cannot hold a connection open.
func newMetricsServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler())
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// serveMetrics runs the Prometheus HTTP server.
func (b *Bouncer) serveMetrics(ctx context.Context) error {
	srv := newMetricsServer(b.cfg.MetricsAddr)

	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	b.log.Info().Str("addr", b.cfg.MetricsAddr).Msg("Prometheus metrics server started")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("metrics server: %w", err)
	}
	return nil
}

func expiresAt(dur time.Duration) time.Time {
	if dur == 0 {
		return time.Time{}
	}
	return time.Now().Add(dur)
}
