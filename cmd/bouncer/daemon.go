package main

import (
	"context"
	"fmt"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/blocklist"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/bouncer"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/capabilities"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/webhook"
	"github.com/rs/zerolog"
)

func runDaemon() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveDaemon(ctx, notifySIGHUP())
}

func serveDaemon(parent context.Context, signals chan os.Signal) error {
	defer signal.Stop(signals)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	log := buildLogger(cfg)
	logStartup(cfg, log)

	store, err := openStore(cfg, log)
	if err != nil {
		return fmt.Errorf("open storage: %w", err)
	}
	defer store.Close()

	client, err := controller.NewClient(ctx, controllerConfig(cfg), log)
	if err != nil {
		return fmt.Errorf("init UniFi client: %w", err)
	}
	defer client.Close()
	// Reconciles and whitelist syncs each list a site's objects once and share
	// that listing between their steps (see controller.BeginPass).
	ctrl := controller.WithListingPasses(client)

	// Loading the firewall infrastructure and the first LAPI pull can take
	// minutes on a large ban list. The health server starts first so
	// container and Kubernetes probes see a live process meanwhile.
	health, err := bouncer.NewHealth(cfg, ctrl, store, log)
	if err != nil {
		return fmt.Errorf("build health server: %w", err)
	}
	healthLn, err := health.Listen()
	if err != nil {
		return err
	}
	// The health server, the infrastructure repair, the periodic reconcile
	// (on a firewall mode change) and the bouncer can each end the daemon, so
	// done has room for all four. Only failures are sent: a nil from a
	// component stopped by the signal would end the shutdown wait before the
	// bouncer has stopped.
	fallbackCount := snapshotFallback(store)
	if cp, err := store.Checkpoints(); err == nil {
		for key, c := range cp {
			if c.At.IsZero() {
				continue
			}
			switch key {
			case storage.StartupKey:
				metrics.StartupSnapshot.Set(float64(c.At.Unix()))
			case "stream":
				metrics.StreamPull.Set(float64(c.At.Unix()))
			default:
				if site, ok := strings.CutPrefix(key, "write:"); ok {
					metrics.SiteWrite.WithLabelValues(site).Set(float64(c.At.Unix()))
				}
			}
		}
	}
	var workers sync.WaitGroup
	var save func() error
	var recorderDone, gateDone <-chan struct{}
	defer func() {
		if !stopWorkers(cancel, &workers, gateDone, recorderDone, save, cfg.ShutdownGracePeriod, log) {
			log.Error().Msg("shutdown grace period exceeded")
			os.Exit(1)
		}
	}()
	done := make(chan error, 4)
	workers.Go(func() {
		if err := health.Serve(ctx, healthLn); err != nil {
			done <- err
		}
	})

	cfPairs, err := cloudflarePairs(cfg)
	if err != nil {
		return err
	}
	var cfSource *cloudflarePairSource
	if cfg.CloudflareWhitelistEnabled {
		cfSource = newCloudflarePairSource(cfPairs)
	}
	if err := resolveSites(ctx, cfg, ctrl, log); err != nil {
		return err
	}
	logSitePairs(cfg, cfg.UnifiSites, log)

	// The notifier is a no-op when WEBHOOK_URL is empty or in dry-run mode.
	webhookURL := cfg.WebhookURL
	if cfg.DryRun {
		webhookURL = ""
	}
	notifier := webhook.New(webhookURL, cfg.WebhookEvents, log)
	workers.Go(func() {

		notifier.Run(ctx)
	})

	fwMgr, err := buildFWManager(cfg, ctrl, store, log, notifier)
	if err != nil {
		return err
	}
	claims := banstate.New(store, fwMgr, cfg.UnifiSites, cfg.DryRun)

	log.Info().Strs("sites", cfg.UnifiSites).Msg("loading firewall infrastructure")
	if err := fwMgr.LoadInfrastructure(ctx, cfg.UnifiSites); err != nil {
		return fmt.Errorf("load infrastructure: %w", err)
	}
	// reconcilesOpen is set once gateReconciles lets reconciles run; a SIGHUP
	// before then must not reconcile bans against a database still empty.
	var reconcilesOpen atomic.Bool
	save = fwMgr.SaveShardRecords

	workers.Go(func() { watchSIGHUP(ctx, signals, cfg, fwMgr, cfSource, reconcilesOpen.Load, log) })
	actions, err := newManualActions(cfg, claims, fwMgr, store, log)
	if err != nil {
		return err
	}
	reporter, err := openReporter(cfg, notifier, log)
	if err != nil {
		return err
	}
	if reporter != nil {
		workers.Go(func() { runReporter(ctx, reporter, notifier, log) })
		health.EnableReports(reporter)
	}
	health.EnableControl(actions, reconcilesOpen.Load)

	recorder, recorderDone, err := newMetricsRecorder(ctx, cfg, log)
	if err != nil {
		return err
	}
	bouncer.BinaryVersion = Version
	bnc, err := bouncer.New(cfg, ctrl, store, fwMgr, claims, recorder, log)
	if err != nil {
		return fmt.Errorf("build bouncer: %w", err)
	}
	if reporter != nil {
		bnc.Reporter = reporter
	}

	if len(cfg.BlocklistURLs) > 0 || cfg.AbuseIPDBURL() != "" {
		protected, err := decision.ParseWhitelist(cfg.BlockWhitelist)
		if err != nil {
			return fmt.Errorf("parse blocklist whitelist: %w", err)
		}
		if len(cfg.BlocklistURLs) > 0 {
			blMgr := blocklist.NewManager(cfg.BlocklistURLs, cfg.BlocklistRefreshInterval, cfg.BanTTL, claims, protected, cfg.DryRun, log)
			blMgr.IPv6Disabled = !cfg.FirewallEnableIPv6
			blMgr.SetMinPrefixes(cfg.BlocklistMinPrefixV4, cfg.BlocklistMinPrefixV6)
			blMgr.SetMaxCoverage(cfg.BlocklistMaxCoverage)
			blMgr.OnRefused = func(r blocklist.Refusal) { fireFeedRefused(notifier, r) }
			workers.Go(func() { blMgr.Run(ctx) })
		}
		if feed := abuseIPDBFeed(cfg); feed.URL != "" {
			abMgr := blocklist.NewFeedManager([]blocklist.Feed{feed}, cfg.AbuseIPDBRefreshInterval, cfg.BanTTL, claims, protected, cfg.DryRun, log)
			abMgr.IPv6Disabled = !cfg.FirewallEnableIPv6
			abMgr.SetMinPrefixes(cfg.BlocklistMinPrefixV4, cfg.BlocklistMinPrefixV6)
			abMgr.SetMaxCoverage(cfg.BlocklistMaxCoverage)
			abMgr.OnRefused = func(r blocklist.Refusal) { fireFeedRefused(notifier, r) }
			workers.Go(func() { abMgr.Run(ctx) })
		}
	}
	janitor := bouncer.NewJanitor(store, claims, cfg.JanitorInterval, log)
	workers.Go(func() {
		if err := janitor.Run(ctx); err != nil {
			log.Warn().Err(err).Msg("janitor exited")
		}
	})
	// Reconcile removes controller IPs the ban database does not hold. A fresh
	// or lost database holds nothing until the first LAPI batch arrives, so
	// reconciling earlier would strip every enforced ban from the controller.
	bnc.OnDegraded = health.MarkDegraded
	bnc.OnStartupSynced(health.MarkSynced)
	if !cfg.DryRun {
		bnc.OnStartupSynced(retireLegacyClaims(claims, log))
	}
	opened := make(chan struct{})
	gateDone = gateReconciles(ctx, bnc.OnStartupSynced, fallbackCount, startupReconcileFallback, func() {
		reconcilesOpen.Store(true)
		close(opened)
	}, log)
	workers.Go(func() {
		select {
		case <-ctx.Done():
			return
		case <-opened:
		}
		if cfg.FirewallReconcileOnStart {
			runStartupReconcile(ctx, fwMgr, cfg.UnifiSites, log)
		}
		if cfg.FirewallReconcileInterval > 0 {
			runPeriodicReconcile(ctx, fwMgr, cfg.UnifiSites, cfg.FirewallReconcileInterval, notifier, done, log)
		}
	})
	workers.Go(func() { repairAndSyncWhitelist(ctx, cfg, ctrl, fwMgr, cfSource, notifier, done, log) })
	workers.Go(func() { done <- bnc.Run(ctx) })
	select {
	case <-ctx.Done():
		return nil
	case err := <-done:
		return err
	}
}

// snapshotFallback runs before any producer can make an empty store look intact.
func snapshotFallback(store storage.Store) func() (int, error) {
	count := func() (int, error) {
		checkpoints, err := store.Checkpoints()
		if err != nil || checkpoints[storage.StartupKey].At.IsZero() {
			return 0, err
		}
		return store.BanCount()
	}
	initial, err := count()
	if initial == 0 || err != nil {
		return func() (int, error) { return 0, err }
	}
	return count
}

// waitDrained waits for drained to close, or for timeout.
func waitDrained(drained <-chan struct{}, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-drained:
		return true
	case <-timer.C:
		return false
	}
}

func logStartup(cfg *config.Config, log zerolog.Logger) {
	for _, w := range cfg.DeprecationWarnings {
		log.Warn().Msg(w)
	}
	if w := cfg.InsecureLAPIURLWarning(); w != "" {
		log.Warn().Str("url", cfg.CrowdSecLAPIURL).Msg(w)
	}
	for _, w := range cfg.InsecureFeedWarnings() {
		log.Warn().Msg(w)
	}
	if cfg.UnifiAPIDebug && log.GetLevel() > zerolog.DebugLevel {
		log.Warn().Str("log_level", cfg.LogLevel).Msg("UNIFI_API_DEBUG logs at debug level; set LOG_LEVEL=debug to see it")
	}
	if len(cfg.BlockWhitelist) == 0 {
		log.Warn().Msg("BLOCK_WHITELIST is empty; add your public WAN address to prevent self-ban")
	}
	log.Info().Str("version", Version).Msg("cs-unifi-bouncer-pro starting")
	log.Info().
		Str("bouncer_type", capabilities.BouncerType).
		Str("layer", capabilities.Layer).
		Bool("ipv4", true).Bool("ipv6", cfg.FirewallEnableIPv6).
		Bool("captcha", capabilities.SupportsCaptcha).
		Bool("appsec", capabilities.SupportsAppSec).
		Msg("bouncer capabilities")
}

// checkSitesExist fails when a configured site is not on the controller, which
// otherwise surfaces later as a bare 401 from the first site-scoped request.
// A failed site listing only warns, so a key that cannot list sites still starts.
func checkSitesExist(ctx context.Context, ctrl controller.Controller, sites []string, log zerolog.Logger) error {
	known, err := ctrl.DiscoverSites(ctx)
	if err != nil {
		log.Warn().Err(err).Msg("could not list UniFi sites to check UNIFI_SITES; continuing")
		return nil
	}
	for _, site := range sites {
		if !slices.Contains(known, site) {
			return fmt.Errorf("UNIFI_SITES: site %q is not on the controller; available sites: %s (use the short site name from the URL, e.g. \"default\")",
				site, strings.Join(known, ", "))
		}
	}
	return nil
}

// filterExcluded removes excluded sites from a site list.
func filterExcluded(sites, excluded []string) []string {
	if len(excluded) == 0 {
		return sites
	}
	excludeSet := make(map[string]bool, len(excluded))
	for _, e := range excluded {
		excludeSet[e] = true
	}
	result := make([]string, 0, len(sites))
	for _, s := range sites {
		if !excludeSet[s] {
			result = append(result, s)
		}
	}
	return result
}

// abuseIPDBFeed builds the AbuseIPDB feed from config. The large lists are
// only usable country-filtered, so its download cap is well above the
// default; the entry cap still applies to what the filter keeps. Pruning
// makes a narrowed filter shrink UniFi on the first fetch after a restart.
func abuseIPDBFeed(cfg *config.Config) blocklist.Feed {
	url := cfg.AbuseIPDBURL()
	if url == "" {
		return blocklist.Feed{}
	}
	return blocklist.Feed{
		URL:        url,
		SourceKind: blocklist.SourceKindAbuseIPDB,
		Include:    countrySet(cfg.AbuseIPDBCountryInclude),
		Exclude:    countrySet(cfg.AbuseIPDBCountryExclude),
		MaxBytes:   64 << 20,
		Prune:      true,
	}
}

func countrySet(codes []string) map[string]struct{} {
	if len(codes) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		set[code] = struct{}{}
	}
	return set
}

func resolveSites(ctx context.Context, cfg *config.Config, ctrl controller.Controller, log zerolog.Logger) error {
	if cfg.UnifiSitesAuto {
		discovered, err := ctrl.DiscoverSites(ctx)
		if err != nil {
			return fmt.Errorf("auto-discover sites: %w", err)
		}
		cfg.UnifiSites = filterExcluded(discovered, cfg.UnifiSitesExclude)
		if len(cfg.UnifiSites) == 0 {
			return fmt.Errorf("auto-discover sites: no site left to manage; discovered %s, UNIFI_SITES_EXCLUDE removes all of them",
				strings.Join(discovered, ", "))
		}
		log.Info().Strs("sites", cfg.UnifiSites).Msg("auto-discovered UniFi sites")
	} else if err := checkSitesExist(ctx, ctrl, cfg.UnifiSites, log); err != nil {
		return err
	}
	slices.Sort(cfg.UnifiSites)
	cfg.UnifiSites = slices.Compact(cfg.UnifiSites)
	if len(cfg.UnifiSites) == 0 {
		return fmt.Errorf("no UniFi sites to manage")
	}
	return cfg.ValidateSiteNames(cfg.UnifiSites)
}

// stopWorkers cancels all producers before draining them. Both signal and
// component-error exits have one deadline, including the final cache save.
func stopWorkers(cancel context.CancelFunc, workers *sync.WaitGroup, gateDone, recorderDone <-chan struct{}, save func() error, grace time.Duration, log zerolog.Logger) bool {
	cancel()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		workers.Wait()
		if gateDone != nil {
			<-gateDone
		}
		if recorderDone != nil {
			<-recorderDone
		}
		if save != nil {
			if err := save(); err != nil {
				log.Warn().Err(err).Msg("save shard records on shutdown")
			}
		}
	}()
	return waitDrained(finished, grace)
}
