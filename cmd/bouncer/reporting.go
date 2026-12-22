package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/abuseipdb"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/bouncer"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/webhook"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
)

// reportDatabase is the file in DATA_DIR that holds the report queue and quota.
// It is separate from bouncer.db, so reporting never waits for ban writes.
const reportDatabase = "abuseipdb.db"

// pauseDatabaseError is the webhook reason for a report database that cannot be
// used, next to the pause reasons of the abuseipdb package.
const pauseDatabaseError = "database_error"

// abuseIPDBBaseURL replaces the address of the AbuseIPDB API in tests.
var abuseIPDBBaseURL string

// reporterConfig builds the reporter's settings from cfg.
func reporterConfig(cfg *config.Config) (abuseipdb.Config, error) {
	whitelist, err := cfg.ReportWhitelist()
	if err != nil {
		return abuseipdb.Config{}, err
	}
	return abuseipdb.Config{
		Path:            filepath.Join(cfg.DataDir, reportDatabase),
		APIKey:          cfg.AbuseIPDBAPIKey,
		Version:         Version,
		BaseURL:         abuseIPDBBaseURL,
		DailyLimit:      cfg.AbuseIPDBReportDailyLimit,
		DryRun:          cfg.DryRun,
		ReportManual:    cfg.AbuseIPDBReportManual,
		Whitelist:       whitelist,
		ScenarioExclude: cfg.ReportScenarioExclude(),
		MinDuration:     cfg.AbuseIPDBReportMinDuration,
	}, nil
}

// openReporter opens the AbuseIPDB reporter, or returns nil when reporting is
// off. A report database that cannot be opened is logged and sent to the
// webhook but does not stop the daemon: blocking does not depend on it.
func openReporter(cfg *config.Config, notifier *webhook.Notifier, log zerolog.Logger) (*abuseipdb.Reporter, error) {
	if !cfg.AbuseIPDBReportEnabled {
		return nil, nil
	}
	rc, err := reporterConfig(cfg)
	if err != nil {
		return nil, err
	}
	rc.OnPause = func(reason string, until time.Time) { fireReportingPaused(notifier, reason, until) }
	reporter, err := abuseipdb.Open(rc, log)
	if err != nil {
		log.Error().Err(err).Msg("AbuseIPDB reporting is off until the next start; blocking is not affected")
		fireReportingPaused(notifier, pauseDatabaseError, time.Time{})
		return nil, nil
	}
	log.Info().Int("daily_limit", rc.DailyLimit).Bool("manual_bans", rc.ReportManual).Bool("dry_run", rc.DryRun).
		Msg("reporting the bans of this CrowdSec installation to AbuseIPDB")
	return reporter, nil
}

// runReporter sends reports until ctx ends, then closes the reporter.
func runReporter(ctx context.Context, reporter *abuseipdb.Reporter, notifier *webhook.Notifier, log zerolog.Logger) {
	if err := reporter.Run(ctx); err != nil {
		log.Error().Err(err).Msg("AbuseIPDB reporting stopped; blocking is not affected")
		fireReportingPaused(notifier, pauseDatabaseError, time.Time{})
	}
	if err := reporter.Close(); err != nil {
		log.Warn().Err(err).Msg("close the AbuseIPDB report database")
	}
}

// fireReportingPaused reports that nothing is sent to AbuseIPDB, at most once
// an hour for each reason. An outage of AbuseIPDB is left out: reports wait and
// are sent once it is over.
func fireReportingPaused(n *webhook.Notifier, reason string, until time.Time) {
	if reason == abuseipdb.PauseAPIUnavailable {
		return
	}
	detail := map[string]any{"reason": reason}
	if !until.IsZero() {
		detail["until"] = until.UTC().Format(time.RFC3339)
	}
	n.FireLimited(webhook.EventReportingPaused, reason, detail)
}

// probeAbuseIPDB checks that AbuseIPDB accepts the API key.
func probeAbuseIPDB(ctx context.Context, rc abuseipdb.Config) diagCheck {
	const name = "abuseipdb_key"
	if rc.APIKey == "" {
		return diagCheck{name, "WARN", "ABUSEIPDB_API_KEY is not set; only a dry run works without it"}
	}
	client := abuseipdb.NewClient(abuseipdb.ClientConfig{APIKey: rc.APIKey, Version: rc.Version, BaseURL: rc.BaseURL})
	switch err := client.CheckKey(ctx); {
	case errors.Is(err, abuseipdb.ErrKeyRejected):
		return diagCheck{name, "FAIL", printable(err.Error()) + "; check ABUSEIPDB_API_KEY"}
	case err != nil:
		return diagCheck{name, "WARN", printable(err.Error())}
	}
	return diagCheck{name, "PASS", "AbuseIPDB accepts the key"}
}

// statusReportsCmd prints the state of AbuseIPDB reporting.
func statusReportsCmd(dataDir *string) *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "reports",
		Short: "Show the AbuseIPDB report queue, quota and pauses",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			status, err := readReportStatus(cmd.Context(), *dataDir)
			if err != nil {
				return err
			}
			return printReportStatus(os.Stdout, status, jsonOut)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Print JSON")
	return cmd
}

// readReportStatus asks the running bouncer, or reads the database of a stopped
// one.
func readReportStatus(ctx context.Context, dataDir string) (abuseipdb.Status, error) {
	var status abuseipdb.Status
	if daemonRunning(dataDir) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		err := callControl(ctx, dataDir, http.MethodGet, bouncer.ReportStatusPath, nil, &status)
		return status, err
	}
	status, err := abuseipdb.ReadStatus(filepath.Join(dataDir, reportDatabase), config.ReportDailyLimitFromEnv())
	if errors.Is(err, fs.ErrNotExist) {
		return status, fmt.Errorf("no report database in %s: AbuseIPDB reporting has not run yet", dataDir)
	}
	return status, err
}

func printReportStatus(out io.Writer, s abuseipdb.Status, jsonOut bool) error {
	if jsonOut {
		return json.NewEncoder(out).Encode(s)
	}
	state := "active"
	switch {
	case s.DryRun:
		state = "dry run"
	case s.PauseReason != "":
		state = fmt.Sprintf("paused: %s until %s", printable(s.PauseReason), formatTime(s.PausedUntil, "-"))
	case !s.BaselineDone:
		state = "waiting for the first CrowdSec decisions"
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FIELD\tVALUE")
	fmt.Fprintf(w, "state\t%s\nqueued\t%d\nquota_used\t%d of %d (resets at 00:00 UTC)\nlast_success\t%s\n",
		state, s.Queued, s.QuotaUsed, s.QuotaLimit, formatTime(s.LastSuccess, "never"))
	if s.LastError != "" {
		fmt.Fprintf(w, "last_error\t%s\n", printable(s.LastError))
	}
	return w.Flush()
}

// unreportCmd deletes the reports about an address from AbuseIPDB.
func unreportCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unreport <IP>",
		Short: "Delete your AbuseIPDB reports about an address",
		Long: `Withdraw a queued report about an address and delete the reports your
AbuseIPDB account made about it, including those other programs sent with the
same account. Reports of other accounts are not affected. While the bouncer
runs, it does this itself through its health server (run the command inside the
bouncer's container).

The ban stays; lift it with unban. A CrowdSec decision made more than 24 hours
after the last report about the address is reported again unless
ABUSEIPDB_REPORT_WHITELIST or BLOCK_WHITELIST lists it.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			addr, err := netip.ParseAddr(args[0])
			if err != nil || addr.Zone() != "" {
				return fmt.Errorf("%q is not a single IP address", args[0])
			}
			addr = addr.Unmap()
			cfg, err := config.Load()
			if err != nil {
				return fmt.Errorf("load config: %w", err)
			}
			if cfg.DryRun {
				return errors.New("a dry run deletes no AbuseIPDB reports; unset DRY_RUN")
			}
			if cfg.AbuseIPDBAPIKey == "" {
				return errors.New("ABUSEIPDB_API_KEY is not set")
			}
			rc, err := reporterConfig(cfg)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			ctx, cancel := context.WithTimeout(ctx, banCommandTimeout)
			defer cancel()
			result, err := unreport(ctx, cfg.DataDir, cfg.AbuseIPDBReportEnabled, rc, addr)
			if err != nil {
				return err
			}
			fmt.Println(unreportMessage(addr, result))
			return nil
		},
	}
}

// unreport deletes the reports about addr through the running bouncer, which
// holds the report database, or through the database of a stopped one. Without
// a database nothing is queued, and only AbuseIPDB is asked.
func unreport(ctx context.Context, dataDir string, enabled bool, rc abuseipdb.Config, addr netip.Addr) (abuseipdb.UnreportResult, error) {
	var result abuseipdb.UnreportResult
	if enabled && daemonRunning(dataDir) {
		err := callControl(ctx, dataDir, http.MethodPost, bouncer.ControlUnreportPath,
			bouncer.ControlUnreportRequest{IP: addr.String()}, &result)
		return result, err
	}
	if _, err := os.Stat(rc.Path); errors.Is(err, fs.ErrNotExist) {
		client := abuseipdb.NewClient(abuseipdb.ClientConfig{APIKey: rc.APIKey, Version: rc.Version, BaseURL: rc.BaseURL})
		result.Deleted, err = client.ClearAddress(ctx, addr)
		return result, err
	}
	rc.DailyLimit = max(rc.DailyLimit, 1) // checked only while reporting is on
	reporter, err := abuseipdb.Open(rc, zerolog.Nop())
	if err != nil {
		return result, err
	}
	result, err = reporter.Unreport(ctx, addr)
	return result, errors.Join(err, reporter.Close())
}

func unreportMessage(addr netip.Addr, r abuseipdb.UnreportResult) string {
	message := fmt.Sprintf("deleted %d AbuseIPDB report(s) about %s", r.Deleted, addr)
	if r.Withdrawn {
		message += " and withdrew the queued one"
	}
	return message
}
