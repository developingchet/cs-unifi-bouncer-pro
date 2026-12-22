package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/firewall"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/logger"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/webhook"
	"github.com/rs/zerolog"
)

// storeLockTimeout bounds the wait for another process to release the database.
const storeLockTimeout = 5 * time.Second

// nopRecorder is a MetricsRecorder that discards all recordings.
// Used when LAPI_METRICS_PUSH_INTERVAL=0 (reporting disabled).
type nopRecorder struct{}

func (nopRecorder) RecordBan(_, _ string) {}

func (nopRecorder) RecordDeletion() {}

func openStore(cfg *config.Config, log zerolog.Logger) (storage.Store, error) {
	if err := checkStoredFormat(cfg.DataDir); err != nil {
		return nil, err
	}
	if cfg.DryRun {
		return storage.NewDryRunStore(cfg.DataDir)
	}
	store, err := storage.NewBboltStore(cfg.DataDir, log, cfg.HistoryMaxEvents)
	if err != nil {
		return nil, err
	}
	if err := dropUnbannable(store, cfg, log); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// checkStoredFormat refuses a database 2.x has not converted. It opens the
// file read-only, because a read-write open already writes to it.
func checkStoredFormat(dataDir string) error {
	store, err := storage.NewBboltStoreReadOnlyTimeout(dataDir, storeLockTimeout)
	if errors.Is(err, storage.ErrDatabaseLocked) {
		return fmt.Errorf("stop the running bouncer before offline commands: %w", err)
	}
	if err != nil {
		// The file is missing, empty or damaged. Opening it for use creates it
		// or reports the damage.
		return nil
	}
	defer func() { _ = store.Close() }()
	return banstate.CheckFormat(store)
}

// dropUnbannable lifts stored bans that BLOCK_WHITELIST or the range guards
// now cover, so changing the whitelist takes effect on restart.
func dropUnbannable(store storage.Store, cfg *config.Config, log zerolog.Logger) error {
	whitelist, err := decision.ParseWhitelist(cfg.BlockWhitelist)
	if err != nil {
		return fmt.Errorf("parse BLOCK_WHITELIST: %w", err)
	}
	dropped, err := banstate.DropUnbannable(store, whitelist)
	if err != nil {
		return fmt.Errorf("drop unbannable bans: %w", err)
	}
	if len(dropped) > 0 {
		log.Warn().Strs("bans", dropped[:min(len(dropped), 20)]).Int("count", len(dropped)).
			Msg("lifted stored bans that are whitelisted, private or broader than /8 (IPv4) or /32 (IPv6); reconcile removes them from UniFi")
	}
	return nil
}

func controllerConfig(cfg *config.Config) controller.ClientConfig {
	return controller.ClientConfig{
		BaseURL:       cfg.UnifiURL,
		Username:      cfg.UnifiUsername,
		Password:      cfg.UnifiPassword,
		APIKey:        cfg.UnifiAPIKey,
		VerifyTLS:     cfg.UnifiVerifyTLS,
		CACertPath:    cfg.UnifiCACert,
		Timeout:       cfg.UnifiHTTPTimeout,
		Debug:         cfg.UnifiAPIDebug,
		ReauthMinGap:  cfg.SessionReauthMinGap,
		ReauthTimeout: cfg.SessionReauthTimeout,
		DryRun:        cfg.DryRun,
		EnableIPv6:    cfg.UnifiDialIPv6,
	}
}

// buildFWManager constructs a firewall.Manager from config, controller, store, and logger.
// It does NOT call EnsureInfrastructure — callers do that themselves when needed.
// notifier receives circuit breaker transitions and shard failures as webhook
// events; pass nil to send none.
func buildFWManager(cfg *config.Config,
	ctrl controller.Controller, store storage.Store, log zerolog.Logger,
	notifier *webhook.Notifier,
) (firewall.Manager, error) {
	cbOpen, cbClose, shardEvents := firewallHooks(notifier)
	namer, err := firewall.NewNamer(
		cfg.GroupNameTemplate,
		cfg.RuleNameTemplate,
		cfg.PolicyNameTemplate)

	if err != nil {
		return nil, fmt.Errorf("build namer: %w", err)
	}

	v4Cap, v6Cap := resolveCapacities(cfg)

	zonePairs, err := cfg.ManagedZonePairs()
	if err != nil {
		return nil, fmt.Errorf("parse zone pairs: %w", err)
	}
	connectionStates, err := cfg.ParseFirewallConnectionStates()
	if err != nil {
		return nil, err
	}
	egressStates, err := cfg.ParseEgressConnectionStates()
	if err != nil {
		return nil, err
	}

	return firewall.NewManager(firewall.ManagerConfig{
		FirewallMode:                cfg.FirewallMode,
		EnableIPv6:                  cfg.FirewallEnableIPv6,
		GroupCapacityV4:             v4Cap,
		GroupCapacityV6:             v6Cap,
		DryRun:                      cfg.DryRun,
		APIShardDelay:               cfg.FirewallAPIShardDelay,
		CircuitBreakerThreshold:     cfg.CircuitBreakerThreshold,
		CircuitBreakerResetInterval: cfg.CircuitBreakerResetInterval,
		ShardMergeThreshold:         cfg.ShardMergeThreshold,
		OnCircuitBreakerOpen:        cbOpen,
		OnCircuitBreakerClose:       cbClose,
		ShardEvents:                 shardEvents,
		LegacyCfg: firewall.LegacyConfig{
			RuleIndexStartV4: cfg.LegacyRuleIndexStartV4,
			RuleIndexStartV6: cfg.LegacyRuleIndexStartV6,
			RulesetV4:        cfg.LegacyRulesetV4,
			RulesetV6:        cfg.LegacyRulesetV6,
			BlockAction:      cfg.FirewallBlockAction,
			LogDrops:         cfg.FirewallLogDrops,
			Description:      cfg.ObjectDescription,
			APIWriteDelay:    cfg.FirewallAPIShardDelay,
		},
		ZoneCfg: firewall.ZoneConfig{
			ZonePairs:              zonePairs,
			Description:            cfg.ObjectDescription,
			LogDrops:               cfg.FirewallLogDrops,
			ConnectionStates:       connectionStates,
			EgressConnectionStates: egressStates,
			APIWriteDelay:          cfg.FirewallAPIShardDelay,
		},
	}, ctrl, store, namer, log), nil
}

// resolveCapacities returns the effective IPv4 and IPv6 shard capacities.
// SHARD_LIMIT is the ceiling for each managed list; the per-family settings
// may lower it but never exceed it.
func resolveCapacities(cfg *config.Config) (v4Cap, v6Cap int) {
	return cfg.ShardCapacities(firewall.ShardLimit)
}

// buildLogger constructs a zerolog.Logger based on config.
func buildLogger(cfg *config.Config) zerolog.Logger {
	level, err := zerolog.ParseLevel(cfg.LogLevel)
	if err != nil {
		level = zerolog.InfoLevel
	}

	var base zerolog.Logger
	if cfg.LogFormat == "text" {
		cw := zerolog.NewConsoleWriter()
		cw.Out = logger.NewRedactWriter(os.Stderr)
		base = zerolog.New(cw).Level(level).With().Timestamp().Logger()
	} else {
		redactWriter := logger.NewRedactWriter(os.Stderr)
		base = zerolog.New(redactWriter).Level(level).With().Timestamp().Logger()
	}
	return base
}
