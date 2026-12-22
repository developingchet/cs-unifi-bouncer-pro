package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/lapihttp"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
)

// validateCmd loads and validates config without making any API calls.
func validateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate",
		Short: "Validate configuration and exit (no API calls)",
		Long: `Load configuration from environment variables, run all validation rules,
and print a human-readable summary. Exits 0 on success, 1 on error.
No API calls are made — safe to run in CI without network access.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				fmt.Fprintf(os.Stderr, "configuration invalid: %v\n", err)
				os.Exit(1)
			}

			pairs, err := cfg.ParseZonePairs()
			if err != nil {
				fmt.Fprintf(os.Stderr, "configuration invalid: %v\n", err)
				os.Exit(1)
			}
			egressPairs, err := cfg.ParseEgressZonePairs()
			if err != nil {
				fmt.Fprintf(os.Stderr, "configuration invalid: %v\n", err)
				os.Exit(1)
			}
			rows := append(zonePairRows("zone_pairs", pairs, cfg), zonePairRows("egress_zone_pairs", egressPairs, cfg)...)
			if cfg.CloudflareWhitelistEnabled {
				cloudflarePairs, err := cfg.ParseCloudflareZonePairs()
				if err != nil {
					fmt.Fprintf(os.Stderr, "configuration invalid: %v\n", err)
					os.Exit(1)
				}
				rows = append(rows, zonePairRows("cloudflare_zone_pairs", cloudflarePairs, cfg)...)
			}

			v4Cap, _ := resolveCapacities(cfg)

			w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "FIELD\tVALUE")
			fmt.Fprintf(w, "firewall_mode\t%s\n", cfg.FirewallMode)
			for _, row := range rows {
				fmt.Fprintf(w, "%s\t%s\n", row[0], row[1])
			}
			fmt.Fprintf(w, "sites\t%s\n", strings.Join(cfg.UnifiSites, ", "))
			fmt.Fprintf(w, "ban_ttl\t%s\n", cfg.BanTTL)
			fmt.Fprintf(w, "shard_capacity\t%d\n", v4Cap)
			fmt.Fprintf(w, "cb_threshold\t%d\n", cfg.CircuitBreakerThreshold)
			fmt.Fprintf(w, "cb_reset_interval\t%s\n", cfg.CircuitBreakerResetInterval)
			fmt.Fprintf(w, "lapi_url\t%s\n", cfg.CrowdSecLAPIURL)
			fmt.Fprintf(w, "unifi_url\t%s\n", cfg.UnifiURL)
			if cfg.MetricsEnabled {
				fmt.Fprintf(w, "metrics_addr\t%s\n", cfg.MetricsAddr)
			} else {
				fmt.Fprintf(w, "metrics_addr\t(disabled)\n")
			}
			fmt.Fprintf(w, "health_addr\t%s\n", cfg.HealthAddr)
			if cfg.AbuseIPDBReportEnabled {
				fmt.Fprintf(w, "abuseipdb_reporting\tup to %d reports a day\n", cfg.AbuseIPDBReportDailyLimit)
			}
			_ = w.Flush()

			for _, warn := range cfg.DeprecationWarnings {
				fmt.Fprintf(os.Stderr, "WARNING: %s\n", warn)
			}
			if w2 := cfg.InsecureLAPIURLWarning(); w2 != "" {
				fmt.Fprintf(os.Stderr, "WARNING: %s\n", w2)
			}
			// Discovered sites are not known without contacting the controller.
			if !cfg.UnifiSitesAuto {
				for _, w2 := range cfg.UnenforcedIPv6Warnings(cfg.UnifiSites) {
					fmt.Fprintf(os.Stderr, "WARNING: %s\n", w2)
				}
			}

			fmt.Println("\nconfiguration valid ✓")
			return nil
		},
	}
}

// diagCheck is a single row in the diagnose output table.
type diagCheck struct {
	name   string
	status string // "PASS", "FAIL", or "" for detail-only rows
	detail string
}

// diagnoseCmd runs a structured connectivity probe against LAPI and UniFi.
func diagnoseCmd() *cobra.Command {
	var lapiAuth bool
	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "Run connectivity checks against LAPI and UniFi controller",
		Long: `Runs three-phase diagnostics:
  1. Load and validate configuration
  2. Probe CrowdSec LAPI reachability (its /health endpoint; with --lapi-auth,
     an authenticated decision query that also checks CROWDSEC_LAPI_KEY)
  3. Probe UniFi controller reachability, and if zone mode: discover and list zones

With ABUSEIPDB_REPORT_ENABLED=true it also asks AbuseIPDB whether it accepts
ABUSEIPDB_API_KEY, which spends one of the account's daily checks, not a report.

CrowdSec records every address that authenticates with a bouncer key as a
separate "<bouncer>@<ip>" entry, which only a removal of the parent key
deletes. Run --lapi-auth from the bouncer's own address, for example
docker exec, or docker run --network container:cs-unifi-bouncer-pro.

Exits 0 when all checks pass, 1 if any check fails.`,
	}
	cmd.Flags().BoolVar(&lapiAuth, "lapi-auth", false, "also check CROWDSEC_LAPI_KEY with an authenticated LAPI query")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		var checks []diagCheck
		allPass := true

		cfg, err := config.Load()
		if err != nil {
			checks = append(checks, diagCheck{"config_valid", "FAIL", err.Error()})
			printDiagChecks(checks)
			os.Exit(1)
		}
		checks = append(checks, diagCheck{
			"config_valid", "PASS",
			fmt.Sprintf("mode=%s sites=%v", cfg.FirewallMode, cfg.UnifiSites),
		})

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		lapiCheck := probeLAPI(ctx, cfg, lapiAuth)
		checks = append(checks, lapiCheck)
		allPass = allPass && lapiCheck.status != "FAIL"

		if cfg.AbuseIPDBReportEnabled {
			rc, err := reporterConfig(cfg)
			if err != nil {
				return err
			}
			reportCheck := probeAbuseIPDB(ctx, rc)
			checks = append(checks, reportCheck)
			allPass = allPass && reportCheck.status != "FAIL"
		}

		ctrl, ctrlErr := controller.NewClient(ctx, controllerConfig(cfg), zerolog.Nop())
		if ctrlErr != nil {
			checks = append(checks, diagCheck{"unifi_reachable", "FAIL", ctrlErr.Error()})
			allPass = false
			printDiagChecks(checks)
			if !allPass {
				os.Exit(1)
			}
			return nil
		}
		defer ctrl.Close()

		if pingErr := ctrl.Ping(ctx); pingErr != nil {
			checks = append(checks, diagCheck{"unifi_reachable", "FAIL", pingErr.Error()})
			allPass = false
		} else {
			checks = append(checks, diagCheck{"unifi_reachable", "PASS", cfg.UnifiURL + " ping ok"})
		}

		if err := resolveSites(ctx, cfg, ctrl, zerolog.Nop()); err != nil {
			printDiagChecks(checks)
			return err
		}
		checks = append(checks, diagCheck{"effective_sites", "PASS", fmt.Sprint(cfg.UnifiSites)})
		versionCheck, zoneOnly := diagnoseVersion(ctx, ctrl, cfg)
		checks = append(checks, versionCheck)
		allPass = allPass && versionCheck.status != "FAIL"

		if cfg.FirewallMode != "legacy" {
			for _, site := range cfg.UnifiSites {
				siteChecks, ok := diagnoseSiteZones(ctx, ctrl, cfg.FirewallMode, site, zoneOnly)
				checks = append(checks, siteChecks...)
				allPass = allPass && ok
			}
		}

		printDiagChecks(checks)
		if !allPass {
			os.Exit(1)
		}
		return nil
	}
	return cmd
}

// probeLAPI checks that the LAPI answers. Without authenticate it queries the
// unauthenticated /health endpoint. An authenticated query also checks the
// key, but CrowdSec registers every new calling address as a separate
// "<bouncer>@<ip>" entry, so it should come from the bouncer's own address.
func probeLAPI(ctx context.Context, cfg *config.Config, authenticate bool) diagCheck {
	const name = "lapi_reachable"
	client, err := lapihttp.NewClient(cfg.CrowdSecLAPIVerifyTLS, cfg.CrowdSecLAPICACert, 10*time.Second)
	if err != nil {
		return diagCheck{name, "FAIL", err.Error()}
	}
	base := strings.TrimRight(cfg.CrowdSecLAPIURL, "/")
	if !authenticate {
		return probeLAPIHealth(ctx, client, base)
	}
	// A GET would move the bouncer's last pull time in the LAPI and make a
	// running daemon's stream miss deletions.
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, base+"/v1/decisions?limit=1", nil)
	if err != nil {
		return diagCheck{name, "FAIL", err.Error()}
	}
	req.Header.Set("X-Api-Key", cfg.CrowdSecLAPIKey)
	req.Header.Set("User-Agent", lapihttp.UserAgent(Version))
	resp, err := client.Do(req)
	if err != nil {
		return diagCheck{name, "FAIL", err.Error()}
	}
	_ = resp.Body.Close()
	detail := fmt.Sprintf("%s → %d %s", cfg.CrowdSecLAPIURL, resp.StatusCode, http.StatusText(resp.StatusCode))
	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return diagCheck{name, "FAIL", detail + " — authentication failed; check CROWDSEC_LAPI_KEY"}
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return diagCheck{name, "PASS", detail}
	default:
		return diagCheck{name, "WARN", detail}
	}
}

func probeLAPIHealth(ctx context.Context, client *http.Client, base string) diagCheck {
	const name = "lapi_reachable"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/health", nil)
	if err != nil {
		return diagCheck{name, "FAIL", err.Error()}
	}
	req.Header.Set("User-Agent", lapihttp.UserAgent(Version))
	resp, err := client.Do(req)
	if err != nil {
		return diagCheck{name, "FAIL", err.Error()}
	}
	_ = resp.Body.Close()
	detail := fmt.Sprintf("%s → %d %s", base+"/health", resp.StatusCode, http.StatusText(resp.StatusCode))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return diagCheck{name, "PASS", detail + " (key not checked; see --lapi-auth)"}
	}
	return diagCheck{name, "WARN", detail}
}

// diagnoseVersion reports the controller's UniFi Network version and whether
// that release applies only the zone-based firewall. A version that cannot be
// read is a warning, as at startup; legacy mode on a zone-only release fails.
func diagnoseVersion(ctx context.Context, ctrl controller.Controller, cfg *config.Config) (diagCheck, bool) {
	const name = "unifi_version"
	site := "default"
	if len(cfg.UnifiSites) > 0 {
		site = cfg.UnifiSites[0]
	}
	raw, err := ctrl.ApplicationVersion(ctx, site)
	if err != nil {
		return diagCheck{name, "WARN", err.Error()}, false
	}
	version, err := controller.ParseNetworkVersion(raw)
	if err != nil {
		return diagCheck{name, "WARN", err.Error()}, false
	}
	if !version.ZoneOnly() {
		return diagCheck{name, "PASS", "UniFi Network " + version.String()}, false
	}
	detail := "UniFi Network " + version.String() + " (zone-based firewall only)"
	if cfg.FirewallMode == "legacy" {
		return diagCheck{name, "FAIL", detail + "; FIREWALL_MODE=legacy rules would block nothing"}, true
	}
	return diagCheck{name, "PASS", detail}, true
}

// diagnoseSiteZones resolves the firewall mode for one site (in auto mode, the
// same way startup does) and lists its zones when the site uses zone mode.
// Listing zones needs the integration API, so running it against a legacy
// site authenticated by username/password would report a false failure.
func diagnoseSiteZones(ctx context.Context, ctrl controller.Controller, mode, site string, zoneOnly bool) ([]diagCheck, bool) {
	if mode == "auto" {
		hasZones, err := ctrl.HasFeature(ctx, site, controller.FeatureZoneBasedFirewall)
		if err != nil {
			return []diagCheck{{"firewall_mode[" + site + "]", "FAIL", err.Error()}}, false
		}
		if !hasZones && zoneOnly {
			return []diagCheck{{"firewall_mode[" + site + "]", "FAIL",
				"site has no firewall zones, and this release applies no legacy rules"}}, false
		}
		if !hasZones {
			return []diagCheck{{"firewall_mode[" + site + "]", "PASS", "legacy (site has no firewall zones)"}}, true
		}
	}
	checks := []diagCheck{{"firewall_mode[" + site + "]", "PASS", "zone"}}
	zones, err := ctrl.DiscoverZones(ctx, site)
	if err != nil {
		return append(checks, diagCheck{"zone_discovery[" + site + "]", "FAIL", err.Error()}), false
	}
	checks = append(checks, diagCheck{"zone_discovery[" + site + "]", "PASS", fmt.Sprintf("%d zones found", len(zones))})
	for _, z := range zones {
		checks = append(checks, diagCheck{"  " + z.Name, "", "id=" + z.ID})
	}
	return checks, true
}

func printDiagChecks(checks []diagCheck) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "CHECK\tSTATUS\tDETAIL")
	for _, c := range checks {
		fmt.Fprintf(w, "%s\t%s\t%s\n", c.name, c.status, c.detail)
	}
	_ = w.Flush()
}
