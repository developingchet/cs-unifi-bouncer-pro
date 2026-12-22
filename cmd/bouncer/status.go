package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/bouncer"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
)

// statusCmd prints a read-only summary of the bbolt database state.
// It opens the database in read-only mode and prints ban counts, group info,
// and policy info. It makes no UniFi or LAPI calls.
func statusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Print a read-only summary of bbolt state (no UniFi or LAPI calls)",
		Long: `Print ban counts, shard groups, and firewall policies stored in bbolt.
Opens the database in read-only mode. While the bouncer runs, its database is
locked. Run status inside the container to query its health server.`,
	}

	defaultDataDir := os.Getenv("DATA_DIR")
	if defaultDataDir == "" {
		defaultDataDir = "/data"
	}
	var dataDir string
	// Persistent so subcommands inherit it.
	cmd.PersistentFlags().StringVar(&dataDir, "data-dir", defaultDataDir,
		"Path to the data directory containing bouncer.db (env: DATA_DIR)")

	var jsonOut bool
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Print JSON")
	cmd.RunE = func(*cobra.Command, []string) error {
		return showStatus(dataDir, "", 50, jsonOut)
	}
	cmd.AddCommand(statusBansCmd(&dataDir), statusIPCmd(&dataDir), statusHistoryCmd(&dataDir), statusSyncCmd(&dataDir),
		statusReportsCmd(&dataDir))
	return cmd
}

// withReadOnlyStore opens the database read-only for the duration of fn. While
// the bouncer runs it holds the database lock, so a snapshot is fetched from
// its health server instead; that works from inside the bouncer's container
// (docker exec) or network namespace.
func withReadOnlyStore(dataDir string, fn func(storage.Store) error) error {
	bouncer.RemoveStaleSnapshots(dataDir, zerolog.Nop())
	store, err := storage.NewBboltStoreReadOnlyTimeout(dataDir, liveLockProbeTimeout)
	if errors.Is(err, storage.ErrDatabaseLocked) {
		return withSnapshotStore(dataDir, fn)
	}
	if err != nil {
		return fmt.Errorf("open store (read-only): %w", err)
	}
	defer store.Close()
	return fn(store)
}

// withSnapshotStore runs fn on a snapshot copied into dataDir. An interrupt
// cancels the download instead of killing the process, so the copy is always
// removed.
func withSnapshotStore(dataDir string, fn func(storage.Store) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	path, err := fetchDBSnapshot(ctx, dataDir)
	if err != nil {
		return fmt.Errorf("the database is locked by the running bouncer, and a snapshot could not be fetched from it "+
			"(run status inside its container, or stop it first): %w", err)
	}
	defer func() {
		if err := os.Remove(path); err != nil {
			fmt.Fprintf(os.Stderr, "remove snapshot %s: %v\n", path, err)
		}
	}()
	fmt.Fprintln(os.Stderr, "reading a snapshot from the running bouncer")
	store, err := storage.OpenBboltFileReadOnly(path)
	if err != nil {
		return fmt.Errorf("open snapshot: %w", err)
	}
	defer store.Close()
	return fn(store)
}

// fetchDBSnapshot saves the running bouncer's database snapshot next to the
// database and returns its path.
func fetchDBSnapshot(ctx context.Context, dataDir string) (string, error) {
	snapshotURL, token, err := statusEndpoint(dataDir, bouncer.DBSnapshotPath)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, snapshotURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set(bouncer.SnapshotTokenHeader, token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s returned HTTP %d", bouncer.DBSnapshotPath, resp.StatusCode)
	}
	f, err := os.CreateTemp(dataDir, bouncer.SnapshotTempPrefix+"*")
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("save snapshot: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("save snapshot: %w", err)
	}
	return f.Name(), nil
}

func newTable() *tabwriter.Writer {
	return tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
}

func isExpired(e storage.BanEntry, now time.Time) bool {
	return !e.ExpiresAt.IsZero() && e.ExpiresAt.Before(now)
}

// formatTime renders t as RFC 3339 UTC, or zero when t is unset.
func formatTime(t time.Time, zero string) string {
	if t.IsZero() {
		return zero
	}
	return t.UTC().Format(time.RFC3339)
}

func showStatus(dir, ip string, limit int, jsonOut bool) error {
	var report bouncer.StatusReport
	store, err := storage.NewBboltStoreReadOnlyTimeout(dir, liveLockProbeTimeout)
	if errors.Is(err, storage.ErrDatabaseLocked) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		path := bouncer.StatusPath + "?ip=" + url.QueryEscape(ip) + "&limit=" + strconv.Itoa(limit)
		err = callControl(ctx, dir, http.MethodGet, path, nil, &report)
	} else if err == nil {
		defer store.Close()
		report, err = bouncer.ReadStatus(store, ip, limit, nil)
	}
	if err != nil {
		return err
	}
	if jsonOut {
		return json.NewEncoder(os.Stdout).Encode(report)
	}
	w := newTable()
	fmt.Fprintln(w, "FIELD\tVALUE")
	fmt.Fprintf(w, "read_at\t%s\nlive\t%v\n", formatTime(report.AsOf, "-"), report.Live)
	if s := report.Summary; s != nil {
		fmt.Fprintf(w, "bans_active\t%d\nbans_expired\t%d\nbans_pending\t%d\ngroups\t%d\npolicies\t%d\ndb_size_bytes\t%d\nlast_group_update\t%s\n", s.Active, s.Expired, s.Pending, s.Groups, s.Policies, s.Bytes, formatTime(s.LastGroupUpdate, "-"))
		for _, k := range slices.Sorted(maps.Keys(s.Freshness)) {
			cp := s.Freshness[k]
			fmt.Fprintf(w, "%s\t%s failures=%d\n", printable(k), formatTime(cp.At, "never"), cp.Failures)
		}
	} else {
		fmt.Fprintf(w, "ip\t%s\n", ip)
		if len(report.Matches) == 0 {
			fmt.Fprintln(w, "status\tnot banned")
		}
		for _, m := range report.Matches {
			fmt.Fprintf(w, "%s\t%s\nrecorded_at\t%s\nexpires_at\t%s\nexpired\t%v\npending\t%v\n", m.Kind, printable(m.Key), formatTime(m.RecordedAt, "-"), formatTime(m.ExpiresAt, "never"), !m.ExpiresAt.IsZero() && !m.ExpiresAt.After(report.AsOf), m.Pending)
			for _, src := range slices.Sorted(maps.Keys(m.Sources)) {
				fmt.Fprintf(w, "source\t%s expires %s\n", printable(src), formatTime(m.Sources[src], "never"))
			}
			for _, site := range slices.Sorted(maps.Keys(m.Sites)) {
				fmt.Fprintf(w, "site\t%s %s\n", printable(site), printable(m.Sites[site]))
			}
		}
		for _, e := range report.Events {
			fmt.Fprintf(w, "%s\t%s %s %s\n", formatTime(e.RecordedAt, "-"), printable(e.Action), printable(e.Origin), printable(e.Scenario))
		}
	}
	return w.Flush()
}

type banFilter struct {
	top      int
	sortBy   string
	expiring time.Duration
	expired  bool
}

type banRow struct {
	ip    string
	entry storage.BanEntry
}

func (f banFilter) apply(bans map[string]storage.BanEntry, now time.Time) []banRow {
	var rows []banRow
	for ip, entry := range bans {
		if isExpired(entry, now) != f.expired {
			continue
		}
		if f.expiring > 0 && (entry.ExpiresAt.IsZero() || entry.ExpiresAt.After(now.Add(f.expiring))) {
			continue
		}
		rows = append(rows, banRow{ip: ip, entry: entry})
	}
	sort.Slice(rows, func(i, j int) bool {
		if f.sortBy == "ip" {
			return rows[i].ip < rows[j].ip
		}
		return rows[i].entry.RecordedAt.After(rows[j].entry.RecordedAt)
	})
	if f.top > 0 && len(rows) > f.top {
		rows = rows[:f.top]
	}
	return rows
}

func statusBansCmd(dataDir *string) *cobra.Command {
	var f banFilter
	cmd := &cobra.Command{
		Use:   "bans",
		Short: "List tracked bans from bbolt",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if f.sortBy != "ip" && f.sortBy != "recorded_at" {
				return fmt.Errorf("--sort must be recorded_at or ip, got %q", f.sortBy)
			}
			return withReadOnlyStore(*dataDir, func(store storage.Store) error {
				bans, err := store.BanList()
				if err != nil {
					return fmt.Errorf("list bans: %w", err)
				}
				now := time.Now()
				w := newTable()
				fmt.Fprintln(w, "IP\tIPv6\tRECORDED_AT\tEXPIRES_AT\tEXPIRED")
				for _, r := range f.apply(bans, now) {
					fmt.Fprintf(w, "%s\t%v\t%s\t%s\t%v\n", printable(r.ip), r.entry.IPv6,
						formatTime(r.entry.RecordedAt, "-"), formatTime(r.entry.ExpiresAt, "-"), isExpired(r.entry, now))
				}
				return w.Flush()
			})
		},
	}
	cmd.Flags().IntVar(&f.top, "top", 0, "Limit output to top N rows (0 = all)")
	cmd.Flags().StringVar(&f.sortBy, "sort", "recorded_at", "Sort by: recorded_at | ip")
	cmd.Flags().DurationVar(&f.expiring, "expiring", 0, "Show only bans expiring within this window (e.g. 24h)")
	cmd.Flags().BoolVar(&f.expired, "expired", false, "Show only already-expired bans")
	return cmd
}

func statusIPCmd(dir *string) *cobra.Command {
	var limit int
	var jsonOut bool
	cmd := &cobra.Command{Use: "ip <IP-or-CIDR>", Short: "Explain exact and covering bans, site placement and history", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		ip, _, err := decision.ParseAndSanitize(args[0])
		if err != nil {
			return err
		}
		return showStatus(*dir, ip, limit, jsonOut)
	}}
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum exact history events (1 to 200)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Print JSON")
	return cmd
}

func statusHistoryCmd(dataDir *string) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "history",
		Short: "Show recent ban/unban audit trail events",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return withReadOnlyStore(*dataDir, func(store storage.Store) error {
				events, err := store.ListEvents(limit)
				if err != nil {
					return fmt.Errorf("list events: %w", err)
				}
				w := newTable()
				fmt.Fprintln(w, "TIME\tACTION\tIP\tORIGIN\tSCENARIO")
				for _, e := range events {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", formatTime(e.RecordedAt, "-"), printable(e.Action), printable(e.IP), printable(e.Origin), printable(e.Scenario))
				}
				return w.Flush()
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of events to show")
	return cmd
}
