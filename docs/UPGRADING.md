# Upgrading

## From 2.x to 3.0

3.0 removes the code that reads data and settings of older releases.

- **Coming from 1.x**: start the latest 2.x release once before 3.0. 2.x converts the database when it opens it; 3.0 refuses an unconverted one with `the database holds data written by 1.x; start the latest 2.x release once to convert it` and changes nothing.
- **Renamed settings** stop startup under their old names. Run `validate` with 3.0 before you deploy it:

  | Old name | New name |
  |----------|----------|
  | `FIREWALL_GROUP_CAPACITY` | `SHARD_LIMIT` |
  | `FIREWALL_GROUP_CAPACITY_V4` | `SHARD_LIMIT_V4` |
  | `FIREWALL_GROUP_CAPACITY_V6` | `SHARD_LIMIT_V6` |
  | `ENABLE_IPV6` | `UNIFI_DIAL_IPV6` |
  | `FIREWALL_BATCH_WINDOW` | `SYNC_INTERVAL` |

  `SHARD_LIMIT` caps the per-family limits, which `FIREWALL_GROUP_CAPACITY` did not. If one of them is larger, set `SHARD_LIMIT` to the larger value and both per-family limits.
- **Removed settings**: `DECISION_RATE_LIMIT`, `DECISION_BURST_SIZE`, `FIREWALL_FLUSH_CONCURRENCY` and `BLOCKLIST_NAME_PREFIX` have no effect and log a warning. Bans are written to the controller in batches, with or without the rate limit.
- **Rolling back** to 2.x needs no restore: the database format is unchanged.

## From 2.6 to 2.7

- A feed that covers more than 25% of the IPv4 address space is refused and its previous bans stay. If you import a list of very large countries, raise `BLOCKLIST_MAX_COVERAGE`; the refused fetch logs the share the feed covers.
- Multicast, `0.0.0.0/8`, `240.0.0.0/4` and other reserved ranges are treated like private ones and are never banned. Stored bans on them are lifted at the next start.
- The LAPI stream no longer follows redirects, like the other LAPI requests. If a proxy redirects `CROWDSEC_LAPI_URL`, for example from `http://` to `https://`, set the final URL.
- A policy or rule that has the name of one of the bouncer's but another description is never changed, also when it appears while the bouncer creates its own.
- The LAPI stream uses the bouncer's own HTTP client instead of the CrowdSec Go library, with the same settings as its other LAPI requests. It therefore honours `HTTP_PROXY` and `HTTPS_PROXY`; add the LAPI host to `NO_PROXY` if the proxy cannot reach it. A certificate from `CROWDSEC_LAPI_CA_CERT` is trusted in addition to the system's CAs. A failed request logs the HTTP status, not the LAPI's error text.
- `DECISION_RATE_LIMIT` and `DECISION_BURST_SIZE` are deprecated and will be removed in 3.0. They still work; remove them, since bans reach the controller in batches either way.
- `ban` and `unban` wait up to two minutes for a running reconcile instead of failing with `controller writes queued for retry`.
- The time of the last stream response in the database can be up to 10 minutes old after a crash. The metric and the live status are exact.
- The bouncer can report your own CrowdSec bans to AbuseIPDB. It is off until you set `ABUSEIPDB_REPORT_ENABLED=true`; see [AbuseIPDB Reporting](CONFIGURATION.md#abuseipdb-reporting). It replaces `cs-abuseipdb-bouncer`: see [Moving from cs-abuseipdb-bouncer](#moving-from-cs-abuseipdb-bouncer).
- Two webhook events are new, `feed_refused` and `abuseipdb_reporting_paused`. With `WEBHOOK_EVENTS` empty they are sent as well; list the events you want to leave them out.

## Moving from cs-abuseipdb-bouncer

The reporting of `cs-abuseipdb-bouncer` is part of this bouncer, which already reads the same decisions. Its database is not imported.

1. Set the new settings, with `DRY_RUN=true` on a test instance first if you want to see what would be reported.
2. Stop and remove the `cs-abuseipdb-bouncer` container. Two reporters with one key would each spend quota on the same address.
3. Start this bouncer with `ABUSEIPDB_REPORT_ENABLED=true`. Bans that exist at that moment are taken as already reported.
4. Delete the old LAPI key with `cscli bouncers delete`, and the old data volume.

| `cs-abuseipdb-bouncer` | Here |
|------------------------|------|
| `ABUSEIPDB_API_KEY` | `ABUSEIPDB_API_KEY`, also as `_FILE` |
| `ABUSEIPDB_DAILY_LIMIT` | `ABUSEIPDB_REPORT_DAILY_LIMIT` |
| `ABUSEIPDB_MIN_DURATION` | `ABUSEIPDB_REPORT_MIN_DURATION`; a duration with a unit, `1h` instead of `3600` |
| `IP_WHITELIST` | `ABUSEIPDB_REPORT_WHITELIST`; `BLOCK_WHITELIST` applies as well |
| `COOLDOWN_DURATION` | None; an address is reported at most once in 24 hours |
| `REPORT_DECISION_TYPES` | None; only bans are reported |
| `ABUSEIPDB_PRECHECK` | None |
| `CROWDSEC_LAPI_TLS_CERT_PATH`, `CROWDSEC_LAPI_TLS_KEY_PATH` | None; the LAPI is used with a key |

Three things differ:

- Bans added with `cscli decisions add` are reported only with `ABUSEIPDB_REPORT_MANUAL=true`.
- `scan-multi_ports`, UDP flood and SYN flood scenarios are never reported, because AbuseIPDB does not accept reports about traffic whose source address can be forged.
- Metrics have other names:

| `cs-abuseipdb-bouncer` | Here |
|------------------------|------|
| `cs_abuseipdb_reports_sent_total` | `crowdsec_unifi_abuseipdb_reports_total{result="accepted"}` |
| `cs_abuseipdb_decisions_skipped_total` | `crowdsec_unifi_abuseipdb_skipped_total` |
| `cs_abuseipdb_api_errors_total` | `crowdsec_unifi_abuseipdb_reports_total` with `result` `rate_limited`, `key_rejected`, `rejected` or `unavailable` |
| `cs_abuseipdb_quota_remaining` | `crowdsec_unifi_abuseipdb_quota_remaining` |
| `cs_abuseipdb_retry_queue_size` | `crowdsec_unifi_abuseipdb_queue_size` |
| `cs_abuseipdb_last_report_success_timestamp_seconds` | `crowdsec_unifi_abuseipdb_last_success_timestamp_seconds` |
| `cs_abuseipdb_last_lapi_pull_timestamp_seconds` | `crowdsec_unifi_stream_pull_timestamp_seconds` |

## From 2.5 to 2.6

- Zone discovery no longer fails when the controller lists a firewall policy without an ID, as some UniFi Network releases before 11 do for generated return policies. Such policies cannot be changed through the API and are left out of discovery. No configuration changes are required.
- Every CrowdSec decision on an address is now applied, not only the longest one the LAPI selects. An address with several decisions stays banned until the last accepted one ends, and a decision excluded by a filter no longer hides one that passes. The first poll after the upgrade can therefore add bans. LAPI releases before 1.4.2 do not support this in the stream; the periodic resync covers them.
- The periodic resync also lifts bans whose CrowdSec decision is gone, which earlier releases kept until they expired. The first resync after the upgrade can lift several at once. If the LAPI's database is recreated, the first resync that finds a decision in the new one lifts every other CrowdSec ban, so restore the database from a backup if you want to keep them. Its log line is now `CrowdSec resync applied changes the stream missed`, with a `released` count beside `recovered`, and lifted bans count in `crowdsec_unifi_decisions_processed_total{action="unban",source="resync"}`.
- `BLOCK_SCENARIO_DURATION_MAP` sets the length of the ban in both directions. A longer override outlasts the decision instead of ending with it, and a shorter one is not applied again by every resync. Deleting a decision in CrowdSec before it ends still lifts the ban. Review overrides that are longer than your CrowdSec profiles use, because they take effect now; see [Duration overrides](CONFIGURATION.md#duration-overrides).
- A boolean setting with an empty value, and an empty `METRICS_ADDR`, `DATA_DIR` or `DECISION_BURST_SIZE`, uses its default. An empty `UNIFI_VERIFY_TLS=` used to turn certificate checks off, as it did for the other settings that default to `true`. Write `false` to turn one off.
- If you run with a downloaded copy of `security/seccomp-unifi.json`, download it again on 32-bit ARM hosts. The earlier profile lacks the syscalls the `linux/arm/v7` image needs to start.
- If you copied `.env.example` for systemd or `docker run --env-file`, move comments that follow a value to their own line; both keep them as part of the value.
- Kubernetes: add `timeoutSeconds: 11` to the readiness probe. `/readyz` can take up to 10 seconds, and the default limit is 1 second.
- The Cloudflare whitelist skips sites on the classic firewall instead of failing for them, and logs a warning when no site is left.
- Cloudflare `crowdsec-whitelist-cloudflare-*` policies without a description, left by early releases, are not removed by the bouncer. Delete them in the UniFi console.
- A block policy or legacy rule you renamed in the UniFi UI gets its name back. If you also changed its action, description or list, it counts as yours: the bouncer keeps it, creates its own again, and no longer deletes it when a shard is pruned or on `drain`. While it uses one of the bouncer's lists, UniFi refuses to delete that list.
- Legacy mode: when another rule holds a shard's rule index, the shard's rule uses the nearest free index below `LEGACY_RULE_INDEX_START_V4` or `_V6` and moves back once its own is free. Every sync used to fail in that case, and the shard had no block rule.
- Port and destination lists edited in the UniFi UI are replaced instead of stopping the bouncer. A destination list created from an address in another notation, such as `2001:DB8::10`, is replaced once after the upgrade.
- Shard merges leave 5% of the capacity free, so a few more shards can remain than before.
- `drain` also removes the bouncer's block policies when its database was lost.
- After a restart or an outage of the controller, a shard is created again within about 30 seconds. The wait used to grow to 30 minutes.

## From 2.4 to 2.5

- Build from source with Go 1.27.5 or later. The image builder and CI use the patched toolchain. The service still runs as UID 65532.
- Back up the data volume while stopped. The first writable open adds a `checkpoints` bucket. Existing ban, group, policy and event formats stay unchanged. After a rollback restore the matching backup before relying on stored freshness.
- Keep the LAPI available during the first upgraded startup. A database without a completed startup checkpoint waits for a full decision response before automatic reconciliation. A failed import exits so the supervisor can restart the daemon and request a fresh snapshot. A pending controller write delays startup readiness and is retried.
- Run `validate` before deployment. Rendered name conflicts across families, directions or zone pairs require distinct templates or zone names. Existing names are preserved. Check site exclusions with `reconcile --dry-run` before any explicit reconcile or drain.
- When `FIREWALL_ENABLE_IPV6=false`, new IPv6 decisions and feed entries are ignored. Manual IPv6 bans fail. Existing claims remain until lifted or expired, and IPv6 unbans remain available.
- Scripts should handle a nonzero result for queued writes, incomplete imports or failed cleanup. An unban with no matching record now reports that fact. `status ip` accepts a CIDR and limits exact event history to 1 through 200. Use a matching CLI and daemon for the new query endpoint.
- Compose and Kubernetes examples allow 40 seconds to stop. If you raise `SHUTDOWN_GRACE_PERIOD`, raise the runtime stop timeout above it.

## Upgrading the controller to UniFi Network 11

UniFi Network 11 moves every site to the zone-based firewall during the
upgrade and no longer applies legacy `WAN_IN`/`WANv6_IN` rules. It needs
UniFi OS 6.0 or newer. The standalone self-hosted Network Application ends at
10.6; self-hosted installs move to UniFi OS Server, which the bouncer treats
like a console (`"layout":"unifi-os"`). Network 11 also drops the USG: keep a
controller whose sites use a USG on 10.6, where legacy mode still works.

Before upgrading a controller that the bouncer manages in legacy mode:

- Create an API key (**Settings → Control Plane → Integrations**) and set
  `UNIFI_API_KEY`. Zone policies are managed through the integration API,
  which does not accept a username and password.
- Set `ZONE_PAIRS` to the zones the block policies should cover, for example
  `External->Internal`.
- Leave `FIREWALL_MODE` at `auto`, or set `zone`. On Network 11 the bouncer
  refuses to start with `FIREWALL_MODE=legacy`, because the rules would be
  created but block nothing.
- Make sure something restarts the bouncer when it exits with an error:
  `restart: unless-stopped` in Compose, `--restart unless-stopped` for
  `docker run`, `Restart=on-failure` under systemd, or a Kubernetes
  Deployment. The bouncer exits on its own when it sees the site move to
  zones (below). A container or binary started without a restart policy
  stays stopped, and nothing is blocked until it is started again.

During and after the upgrade:

- The startup log reports the controller's release (`detected UniFi Network
  version`, with `network_version` and `zone_only`), and `diagnose` shows it
  in the `unifi_version` row.
- A bouncer that keeps running through the upgrade re-checks its legacy sites
  on every periodic reconcile. Once the controller reports Network 11, or
  `FIREWALL_MODE=auto` finds zones on the site, it logs `firewall mode
  changed` and exits with an error, and the restart policy starts it again in
  zone mode. With `FIREWALL_RECONCILE_INTERVAL=0` nothing is re-checked;
  restart the bouncer once the upgrade has finished.
- The shard lists keep their names through the migration, and zone mode picks
  them up with their members. The migration turns the bouncer's legacy rules
  into zone policies. The bouncer recognises those by name (a rule its
  database records, or the `RULE_NAME_TEMPLATE` prefix, `crowdsec-drop-` by
  default) and by blocking one of its shard lists. Once its own block
  policies (`crowdsec-policy-*`) cover a list, it deletes the converted
  policies that block that list, then forgets the old rules. A converted
  policy whose list has no block policy yet is kept, so bans stay enforced.

## From 2.3 to 2.4

### Before upgrading to 2.4

2.4 refuses to start with some settings that 2.3 accepted or ignored (listed
under [Settings now rejected](#settings-now-rejected)): a zone pair named
twice, `METRICS_ADDR` and `HEALTH_ADDR` on one port, negative durations, an
invalid `FIREWALL_BATCH_WINDOW`, unknown legacy rulesets, out-of-range rule indexes,
legacy group names over 64 characters, unreadable CA certificate files and an
`ENABLE_IPV6` that is not a boolean. While the bouncer is down it enforces no
new bans. The compose files run `latest`, so a plain pull upgrades; check the
configuration with the new image before restarting:

```bash
docker compose pull
docker compose run --rm --no-deps cs-unifi-bouncer-pro validate
docker compose up -d
```

### Changes

The compose files still run `latest`, and now read `BOUNCER_IMAGE` from
`.env` when it is set, so a release or `@sha256:` digest can be pinned without
editing the compose file (see [SETUP.md](SETUP.md#updating)). Release images
are also published to `ghcr.io/developingchet/cs-unifi-bouncer-pro`, with
their own signature and attestations (see [SECURITY.md](../SECURITY.md#supply-chain-integrity)).

Building from source now requires Go 1.27.3 or newer, which fixes
CVE-2026-111943 in `crypto/x509`. From 2.4.1 it requires Go 1.27.4, which
fixes GO-2026-6859, a crash of HTTP/1 servers such as the health and control
endpoints; the 2.4.1 images are built with it. 2.4.1 changes no settings or
behaviour, so upgrading from 2.4.0 needs no action. 2.4.2 updates the
dependencies, among them `crowdsec` 1.8.3 and `bbolt` 1.5.1, and the base
image of the build stage; it changes no settings or behaviour either, so
upgrading from 2.4.1 needs no action.

Behaviour that changes without action:

- **Egress blocking**: `EGRESS_ZONE_PAIRS` is new; nothing changes until it
  is set (see [CONFIGURATION.md](CONFIGURATION.md#egress-blocking)).
- **Refused ban entries are retried**: an entry the controller refuses is
  left out of its shard for an hour and then offered again, instead of until
  the next restart. A shard leaves out at most 10 entries; past that the
  write fails.
- **`DECISION_RATE_LIMIT` paces bans only**: deleted and expired decisions
  are applied at once. Before, each took a token, and the first stream block
  after a restart lists every expired decision the LAPI still holds, so a low
  limit kept `/readyz` at 503 for minutes while they were worked through.
- **Reconcile reads count toward the circuit breaker**: a reconcile's
  membership reads and policy or rule checks that fail with a transport
  error, a timeout, a 5xx or a 401 now count like a failed shard write, so a
  controller that stops answering during a reconcile opens the breaker
  instead of leaving queued bans waiting behind it. A 400, 404, 409 or 429
  does not count.
- **SIGHUP before the first CrowdSec batch** only repairs the block policies
  for the new zone pairs; bans are reconciled once the startup reconcile runs.
  A deployment with no zone-mode site now takes the legacy skip path on a
  SIGHUP (`SIGHUP: ZoneManager not available (legacy mode?), skipping
  reload`, at warn) instead of logging an error about empty zone pairs.
- **A complete first batch**: `/readyz`, the reconcile gate and the
  retirement of 1.x claims wait for the first decision block to be applied in
  full. A shutdown during that block leaves them to the next start.
- **Zone pairs from a file**: `ZONE_PAIRS_FILE`, `EGRESS_ZONE_PAIRS_FILE`
  and `CLOUDFLARE_ZONE_PAIRS_FILE` are new. A SIGHUP reads them again, so
  pairs kept in a file change without a restart; pairs in the environment
  still need one.
- **Cloudflare pairs on SIGHUP**: while the Cloudflare whitelist runs, a
  SIGHUP applies a changed `CLOUDFLARE_ZONE_PAIRS` and syncs the whitelist
  at once; before, it needed a restart. The new pairs take effect only once
  the `ZONE_PAIRS` reload has succeeded. Pairs that name a zone a site does
  not have refuse the whole reload (`SIGHUP: Cloudflare zone pairs refused;
  keeping the current zone pairs`); sites on the classic firewall are skipped
  by that check, as they have no zones. A failed sync fires
  `cloudflare_whitelist_sync_failed` with the new phase `reload`.
- **What SIGHUP does not apply**: a SIGHUP logs, at info, the names of
  changed settings it does not apply (`SIGHUP: changed settings take effect
  only after a restart`), such as a rotated `_FILE` secret, which still
  needs a restart.
- **Zone pairs for one site**: a `site/` prefix (`branch/Wan->Lan`) limits a
  `ZONE_PAIRS`, `EGRESS_ZONE_PAIRS` or `CLOUDFLARE_ZONE_PAIRS` pair to one
  site, and a site with prefixed pairs uses only those, so one instance can
  manage sites whose zones have different names (see
  [CONFIGURATION.md](CONFIGURATION.md#pairs-for-one-site)). Pairs without a
  prefix apply to every site as before. A zone name that contains `/` is now
  read as a site prefix; use the zone's ID instead. With
  `FIREWALL_MODE=zone`, validation requires every site in `UNIFI_SITES` to
  be left with a pair (`ZONE_PAIRS leaves site "branch" without a zone pair;
  add a pair without a site prefix or one starting with "branch/"`), since a
  site on the zone-based firewall without one cannot start. With `auto`,
  once a `ZONE_PAIRS` pair has a prefix, the same text is a startup warning
  ending `; if the site uses the zone-based firewall it will not start`: a
  site on the classic firewall needs no pair.
- **Feed redirects through a proxy**: with `HTTPS_PROXY` or `HTTP_PROXY` set,
  a feed redirect to another host is followed only when that host name
  resolves, from the bouncer, to public addresses. A redirect to a name the
  bouncer cannot resolve itself now fails the fetch, and the feed keeps its
  previous bans.
- **Flow reports on Network 11**: repairs keep a zone policy's Insights flow
  report setting (`reportFlowEnabled`) instead of resetting it to on.
- **API metrics by site**: `crowdsec_unifi_api_calls_total` and
  `crowdsec_unifi_api_duration_seconds` carry a `site` label, empty for calls
  that belong to no site. Queries that select series by their exact label set
  need `site` added or summed away, for example
  `sum by (endpoint) (rate(crowdsec_unifi_api_calls_total[5m]))`.
- **Feed metrics**: `crowdsec_unifi_feed_entries`,
  `crowdsec_unifi_feed_last_success_timestamp_seconds` and
  `crowdsec_unifi_feed_fetch_errors_total` are new, one series per
  `BLOCKLIST_URLS` entry and for the AbuseIPDB feed, labelled with the feed's
  claim source rather than its URL (see
  [External Blocklists](CONFIGURATION.md#external-blocklists)). The metric
  count rises from 25 to 28.
- **Manual commands while running**: `ban`, `unban` and `reconcile` no
  longer need the bouncer stopped. Run inside its container, they ask the
  running bouncer to do the work through `HEALTH_ADDR`; `status sync` is
  new. Manual bans and unbans now appear in `status history` with origin
  `manual`.
- **More webhook events**: `firewall_mode_changed`, `shard_create_failed`,
  `ban_entry_refused` and `cloudflare_whitelist_sync_failed` are new. With
  `WEBHOOK_URL` set and `WEBHOOK_EVENTS` empty they are sent as well; list
  the events to keep receiving only the earlier three.
- **Decision types**: `BLOCK_DECISION_TYPES` is new and defaults to `ban`,
  so captcha and other non-ban decisions are still ignored until it lists
  them (see [CONFIGURATION.md](CONFIGURATION.md#decision-filtering)).
- **`crowdsec_unifi_active_bans` per site**: the gauge counts the addresses in
  each site's shards, so a site whose ban could not be applied shows fewer.
  Before, every site showed the size of the whole ban database.
- **Shard records in the database**: a shard's member list is saved when the
  shard is created, then at most every 10 minutes, at each reconcile and on
  shutdown, instead of after every write to the controller. `status` reports
  `last_group_update` from those saves.
- **Shard 0 is pruned too**: an emptied shard 0 is deleted with its rule or
  policies at the next reconcile like any other empty tail shard, instead of
  keeping a list holding only the placeholder address until a restart. The
  next ban of the family creates a shard again.
- **Cloudflare whitelist without IPv6**: with `FIREWALL_ENABLE_IPV6=false`
  the whitelist keeps only the IPv4 list and ALLOW policies, removes IPv6
  ones an earlier run created, and warns about a pair whose destination IPs
  are all IPv6. Before, it created IPv6 ALLOW policies with no block policies
  behind them.
- **`drain` and pruning finish**: a rule or group the controller no longer
  holds (`api.err.IdInvalid`) is confirmed against the listing and counted as
  deleted, the records of objects removed with a placeholder-only shard are
  dropped, and a site still on the legacy firewall no longer fails the
  Cloudflare whitelist drain. Each of these stopped `drain` or shard pruning
  part-way before.
- **1.x data converted when the database opens**: bans without claims,
  cache records keyed by name and blocklist claims keyed by URL are
  converted each time the database is opened, instead of being checked on
  every request, so a database that 1.x wrote to after a rollback is
  converted again on the next upgrade. A 1.x database upgraded straight to
  2.4 is converted the same way. A 1.x ban that an active CrowdSec decision
  claims in the first LAPI batch is lifted when that decision is deleted;
  before, deleting any decision for the address lifted it. One that no
  decision claims stays until it expires. `DRY_RUN` converts nothing, so a
  dry run against a 1.x database shows its bans without claims.
- **Legacy rules removed with their group**: when a shard's group is pruned,
  merged away or drained, every rule of the bouncer's that uses only that
  group is deleted first, with either block action (`drop` or `reject`) and
  any ruleset. A rule left by an
  earlier `FIREWALL_BLOCK_ACTION` or `LEGACY_RULESET_*` whose database record
  was lost no longer keeps the group from being deleted or stays behind
  after `drain`. Pruning and draining a legacy shard list the site's rules
  once more to find them.
- **IPv6 warning per site**: the warning that IPv6 bans have no policy to
  enforce them is checked for each site with the pairs that site uses, and
  names the site. It is logged once the sites are known (after discovery
  with `UNIFI_SITES_AUTO`), again after each SIGHUP reload, and printed by
  `validate`. Its text changed: it now reads `every ZONE_PAIRS pair of site
  "<site>" is limited to IPv4 destination addresses`.
- **Quoted lists**: a quoted list value such as
  `CROWDSEC_ORIGINS="crowdsec,lists"` is unquoted before it is split. Before,
  the quotes stayed on the first and last elements, so that origin filter
  matched no decision and `UNIFI_SITES="default,branch"` named sites that do
  not exist. Every setting is now unquoted the same way, including
  `UNIFI_SITES_EXCLUDE`, `BLOCKLIST_URLS`, `WEBHOOK_URL`, `WEBHOOK_EVENTS`,
  `BLOCK_SCENARIO_DURATION_MAP`, durations, numbers and booleans, which kept
  their quotes before. A list whose elements are quoted one by one, such as
  `UNIFI_SITES='default','branch'`, still reads as those elements; this now
  also holds for `BLOCK_SCENARIO_DURATION_MAP`, the connection state lists
  and the AbuseIPDB country lists.
- **Blank durations**: a duration setting left empty, such as `SYNC_INTERVAL=`
  in an env file, takes its default. Before, it stopped startup with
  `'sync_interval' time: invalid duration ""`.

Renamed settings. The old names keep working with the same effect, and each
one in use logs a deprecation warning at startup:

| Old name | New name |
|----------|----------|
| `FIREWALL_GROUP_CAPACITY` | `SHARD_LIMIT` |
| `FIREWALL_GROUP_CAPACITY_V4` | `SHARD_LIMIT_V4` |
| `FIREWALL_GROUP_CAPACITY_V6` | `SHARD_LIMIT_V6` |
| `ENABLE_IPV6` | `UNIFI_DIAL_IPV6` |

`SHARD_LIMIT_V4` and `SHARD_LIMIT_V6` take precedence over the old per-family
names, and `UNIFI_DIAL_IPV6` over `ENABLE_IPV6`. Replacing
`FIREWALL_GROUP_CAPACITY` with `SHARD_LIMIT` keeps the same shard sizes
unless a per-family setting is larger than it: `SHARD_LIMIT` caps the
per-family settings, `FIREWALL_GROUP_CAPACITY` did not. `ENABLE_IPV6` still
accepts only the boolean forms Go reads (`true`, `false`, `1`, `0`, ...); any
other value, such as `yes`, stops startup with `ENABLE_IPV6 must be true or
false; got "yes"`, also when `UNIFI_DIAL_IPV6` is set.

### Settings now rejected

These configurations were accepted by 2.3 and now stop
startup with a validation error, and a SIGHUP reload that introduces one is
refused; run `validate` before upgrading:

- **A zone pair named twice**: `ZONE_PAIRS` and `CLOUDFLARE_ZONE_PAIRS`
  reject a `src->dst` pair that appears twice for one site, as
  `EGRESS_ZONE_PAIRS` already did (`ZONE_PAIRS names External->Internal
  more than once`). The two entries shared policy and filter list names and
  overwrote each other, so only one was enforced. Merge them into one entry
  with all the ports: `External->Internal:80,443`.
- **`METRICS_ADDR` and `HEALTH_ADDR` on one port**: the addresses are
  compared as listen addresses, so `0.0.0.0:8081` and `:8081` clash; before,
  only identical strings were refused and the second listener failed at
  startup.
- **Negative durations**: `LAPI_METRICS_PUSH_INTERVAL` and
  `BLOCK_MIN_DURATION` reject negative values (`0` still disables them).
- **`FIREWALL_BATCH_WINDOW`** that is not a duration fails validation
  instead of being ignored.
- **Legacy rule settings**: with `FIREWALL_MODE=legacy` or `auto`,
  `LEGACY_RULESET_V4` must be one of the classic IPv4 rulesets (`WAN_IN`,
  `WAN_LOCAL`, `LAN_IN`, ...) and `LEGACY_RULESET_V6` one of the IPv6 ones
  (`WANv6_IN`, ...), and `LEGACY_RULE_INDEX_START_V4` and `_V6` must be
  between 1 and 99999.
- **Long group names**: with `FIREWALL_MODE=legacy`, a
  `GROUP_NAME_TEMPLATE` whose first shard renders a name longer than 64
  characters fails validation (`GROUP_NAME_TEMPLATE renders "..." (65
  characters) for site "default"; legacy firewall groups are limited to 64
  characters`). The classic API refused every such group, so no shard could
  be created. With `auto`, where the sites may all use the zone-based
  firewall, whose lists and policies accept names of up to 1000 characters,
  the same text is logged as a warning at startup and printed by `validate`,
  ending `; sites on the legacy firewall will fail to create that group`.
- **CA certificate files**: `UNIFI_CA_CERT` and `CROWDSEC_LAPI_CA_CERT` must
  name a readable file holding a PEM certificate. Before, a wrong path passed
  `validate` and stopped the daemon when it built its HTTP client.

## From 2.2 to 2.3

The periodic LAPI resync (`CROWDSEC_RESYNC_INTERVAL`) now accepts a decision
list of at most 64 MiB, down from 256 MiB, and at most 500,000 decisions.
64 MiB holds about 300k decisions, twice a ~150k-decision community blocklist.
Anything other than whitespace after the list is now an error; before, it was
ignored. A response that breaks one of these limits is not applied: the
bouncer logs `CrowdSec decision resync failed` at warn level with one of these
errors and tries again at the next interval.

- `decision list exceeds 64 MiB`
- `decode decision list: decision list has more than 500000 decisions`
- `decode decision list: unexpected data after the decision list`

The decision stream is not affected, so new decisions are still applied; only
the recovery of decisions the stream skipped stops. If your LAPI holds more
active decisions than the caps allow, set `CROWDSEC_RESYNC_INTERVAL=0` to stop
the warnings; a restart still delivers every active decision. The 512Mi memory
limit in the example Kubernetes Deployment is unchanged and covers a list at
the caps.

Building from source now requires Go 1.27.2 or newer. The release images and
binaries are built with Go 1.27.2, which includes the fixes for CVE-2026-78667
and CVE-2026-97031.

## From 2.1 to 2.2

The health server now starts before the firewall infrastructure is loaded, so
`/healthz` answers within seconds of startup even on a large ban list.

`/readyz` returns 503 with the body `starting` until the first decision batch
from the LAPI has been processed. On a ban list of ~100k decisions that takes
several minutes, and while the LAPI is unreachable at startup it does not end.
`HEALTH_CHECK_LAPI=false` does not skip this wait; it still only controls
whether `/readyz` checks the LAPI afterwards. Anything that waits for `/readyz`
to return 200 after a restart needs a timeout that covers the first pull.

The Docker image and both compose files raise the healthcheck `start_period`
from 15s to 120s. A compose file or orchestrator that sets its own healthcheck
keeps its own values; copy the new one if you see the container restart or
report unhealthy during startup. The example Kubernetes Deployment adds a
`startupProbe` on `/healthz` and sets `progressDeadlineSeconds: 1200`; see
[Kubernetes](kubernetes/README.md#health-endpoints).

An empty `HEALTH_ADDR` is now rejected at startup.

A login the controller refuses (HTTP 400, 401 or 403) is retried after a
backoff that grows to 30 minutes and is logged at error level, because every
attempt with a wrong password counts toward the UniFi OS login lockout. After
correcting `UNIFI_USERNAME` or `UNIFI_PASSWORD`, restart the bouncer rather
than waiting for the next attempt. A 429 on login is waited out for 1 to 16
minutes; see
[UniFi login is rate limited](TROUBLESHOOTING.md#unifi-login-is-rate-limited).

With `FIREWALL_MODE=zone`, an empty `ZONE_PAIRS` now fails startup, and a
SIGHUP reload that would leave it empty is rejected and the running pairs are
kept. Before, it deleted every block policy the bouncer managed.

The `ban` subcommand refuses the addresses the daemon would never ban: private
and loopback addresses, `BLOCK_WHITELIST` entries and ranges broader than /8
(IPv4) or /32 (IPv6).
`unban` reminds you to delete the CrowdSec decision as well, since the daemon
otherwise applies it again. `drain` now also removes staged zone policies, the
per-pair filter lists and, with an API key, the Cloudflare whitelist objects.

`CLOUDFLARE_IPV4_URL` and `CLOUDFLARE_IPV6_URL` must now be `https://` URLs; an
`http://` URL fails startup. A fetched list is rejected, keeping the ranges
from the last successful sync, when it is empty, has more than 1000 entries,
or contains a range that is private, non-public, broader than a /12 (IPv4) or
broader than a /29 (IPv6).

A blocklist feed whose country filter rejects every entry now keeps its
previous bans and logs an error; before, it released all of them. A feed that
lists fewer than half of its previous entries is applied without pruning. Both
cases, and a partially malformed response, log `blocklist: feed applied without
pruning`, which replaces `blocklist: partial feed applied; pruning skipped`. See
[Blocklist import](CONFIGURATION.md#external-blocklists). New settings
`BLOCKLIST_MIN_PREFIX_V4` (default `8`) and `BLOCKLIST_MIN_PREFIX_V6` (default
`32`) set the shortest prefix accepted for a feed entry.

Kubernetes manifests, re-apply all of them:

- `secret.example.yaml` now defines a Secret and a ConfigMap. The Secret holds
  only `UNIFI_API_KEY`, `UNIFI_USERNAME`, `UNIFI_PASSWORD` and
  `CROWDSEC_LAPI_KEY`; the Deployment mounts it as files under
  `/run/secrets/cs-unifi-bouncer-pro` and sets the matching `*_FILE` variables
  instead of loading the Secret with `envFrom`. Everything else (`UNIFI_URL`,
  `CROWDSEC_LAPI_URL`, `ZONE_PAIRS`, and any setting you added to the Secret)
  moves to the ConfigMap, which the Deployment loads with `envFrom`. A
  Deployment applied without the new ConfigMap does not start.
- `networkpolicy.yaml` no longer allows ingress on the health port or from
  every source on the metrics port: metrics are reachable from the `monitoring`
  namespace only. Egress is limited to cluster DNS, one controller address and
  the CrowdSec LAPI pods. Edit the marked placeholders before applying, or the
  bouncer loses its controller or LAPI connection.
- The memory limit rises from 256Mi to 512Mi, above the 256 MiB cap on a LAPI
  resync response. The pod also gets the `RuntimeDefault` seccomp profile and
  no service account token.

systemd: copy the new `docs/systemd/cs-unifi-bouncer-pro.service` over the
installed unit and run `systemctl daemon-reload`.

- The unit now sets `HEALTH_ADDR=127.0.0.1:8081` and
  `METRICS_ADDR=127.0.0.1:9090`. A remote Prometheus that scraped the host
  stops reaching the metrics port; set `METRICS_ADDR` in the environment file
  to an address it can reach. The environment file overrides the unit.
- Added `UMask=0077`, `ProtectProc=invisible`, `ProcSubset=pid`,
  `ProtectKernelLogs=yes`, `ProtectClock=yes`, `ProtectHostname=yes` and
  `SystemCallArchitectures=native`. `ProtectProc` and `ProcSubset` need
  systemd 247; remove them on an older release.

Seccomp: if you run with a downloaded copy of `security/seccomp-unifi.json`,
download it again. `clone` is now allowed only without namespace flags and
`clone3` returns `ENOSYS`, so the runtime creates threads through `clone`. A
profile of your own that allows `clone3` keeps working.

`/readyz` caches its result for 5 seconds. A dependency that recovers is
reported ready up to 5 seconds later.

A webhook endpoint that answers with a redirect no longer receives the event:
the redirect is logged and not followed, so point `WEBHOOK_URL` at the final
URL. An `http://` `WEBHOOK_URL` logs a warning at startup.

## From 2.0 to 2.1

Building from source now requires Go 1.27.1 or newer.

AbuseIPDB list importing is opt-in. Set `ABUSEIPDB_LIST` to a report window to
enable it, then optionally set `ABUSEIPDB_COUNTRY_INCLUDE` or
`ABUSEIPDB_COUNTRY_EXCLUDE`. See the
[configuration reference](CONFIGURATION.md#abuseipdb-blocklist) for the
available windows, limits, and refresh behavior. Existing `BLOCKLIST_URLS`
continue to work independently, including when a generic feed and AbuseIPDB
use the same URL.

On startup, existing URL-based blocklist claim sources are migrated to opaque
keys while preserving their expiry. A complete AbuseIPDB refresh removes only
its own claims for entries no longer selected. If a response contains invalid
lines, valid entries are still applied, but old claims are not pruned that
round. Once `BAN_TTL` has elapsed since the last complete fetch, stale claims
are no longer extended and expire at their existing deadlines.

Feed logs now show only scheme and host, and new persisted claim keys contain
no URL path or query string. Log redaction also covers base64-encoded Bearer
tokens.

## From 1.x to 2.0

2.0 turns on secure defaults and rejects settings that 1.x ignored or accepted
silently. Most deployments need one or two lines added to `.env`. Read
[Before you upgrade](#before-you-upgrade) and [Action required](#action-required)
first; the rest describes behaviour that changes without any action.

### Before you upgrade

1. Back up the bouncer's database (`/data/bouncer.db` in the container, or the
   `DATA_DIR` you configured). 2.0 rewrites its cache keys on first start, and
   1.x cannot read them back. To roll back, restore the backup, or run
   `cs-unifi-bouncer-pro drain` with 2.x first and then start 1.x. Upgrading
   again converts the bans and records 1.x wrote in the meantime, as on the
   first upgrade.
2. Run `cs-unifi-bouncer-pro validate` with the 2.0 image against your
   current environment. It checks the configuration without contacting the
   controller or the LAPI; only the `UNIFI_SITES` check against the
   controller and the zone-mode check for `FIREWALL_MODE=auto` wait until
   startup.

### Action required

These stop a working 1.x deployment from starting, or change what it connects to.

| Setting | 1.x | 2.0 | What to do |
|---|---|---|---|
| `CROWDSEC_LAPI_URL` with `http://` and a non-loopback host | warning | startup error | Set `CROWDSEC_LAPI_ALLOW_HTTP=true` if the LAPI is on a trusted local network (the default Compose setup, `http://crowdsec:8080`), or switch the LAPI to HTTPS |
| `CROWDSEC_LAPI_URL` default | `http://crowdsec:8080` | `https://crowdsec:8080` | If you never set it and your LAPI serves plain HTTP, set `CROWDSEC_LAPI_URL=http://crowdsec:8080` and `CROWDSEC_LAPI_ALLOW_HTTP=true` |
| `UNIFI_VERIFY_TLS` default | `false` | `true` | For a self-signed controller certificate, mount it and set `UNIFI_CA_CERT`, or set `UNIFI_VERIFY_TLS=false` (logs a warning) |
| `UNIFI_REQUIRE_HTTPS` default | `false` | `true` | An `http://` `UNIFI_URL` is refused; set `UNIFI_REQUIRE_HTTPS=false` to allow it |
| `ZONE_PAIRS_SCENARIO_MAP` | accepted, no effect | startup error | Remove it; per-scenario policies were never provisioned |
| `FIREWALL_MODE=zone` without `UNIFI_API_KEY` | accepted | startup error | Set `UNIFI_API_KEY`; a username and password can only manage legacy rules |
| `FIREWALL_MODE=auto` with a username and password on a zone-based site | fell back to legacy | startup error | Set `UNIFI_API_KEY`, or `FIREWALL_MODE=legacy` if legacy rules are still enforced on that site |
| `CLOUDFLARE_WHITELIST_ENABLED=true` in legacy mode or without `UNIFI_API_KEY` | accepted, no effect | startup error | Use zone mode with an API key, or disable the whitelist |

Kubernetes and custom seccomp setups:

- Re-apply `docs/kubernetes/networkpolicy.yaml`: controller egress now also
  allows TCP 8443, which a self-hosted Network Application uses.
- `docs/kubernetes/secret.example.yaml` now uses `https://` for the LAPI. An
  existing secret with an `http://` URL needs `CROWDSEC_LAPI_ALLOW_HTTP: "true"`.
- If you run with a downloaded copy of `security/seccomp-unifi.json`, download
  it again: 2.0 needs the `mkdirat` syscall.

### Settings now checked at startup

1.x accepted these and misbehaved later; 2.0 stops with an error naming the
setting.

- `UNIFI_URL` and `CROWDSEC_LAPI_URL` must be absolute URLs with a host and
  without a username or password in them.
- `UNIFI_SITES` must list at least one site unless `UNIFI_SITES_AUTO=true`.
  Each site is checked against the controller, and the error lists the
  available sites (use the short name from the controller URL, such as
  `default`). With auto-discovery, a `UNIFI_SITES_EXCLUDE` that removes every
  site is an error.
- `METRICS_ADDR` and `HEALTH_ADDR` must differ when metrics are enabled.
- Durations and counts must be usable: `CROWDSEC_POLL_INTERVAL`,
  `SHUTDOWN_GRACE_PERIOD`, `UNIFI_HTTP_TIMEOUT`, `SESSION_REAUTH_TIMEOUT` and
  `CIRCUIT_BREAKER_RESET_INTERVAL` must be positive;
  `CIRCUIT_BREAKER_THRESHOLD` at least 1; `FIREWALL_API_SHARD_DELAY`,
  `FIREWALL_RECONCILE_INTERVAL` and `SESSION_REAUTH_MIN_GAP` not negative;
  `DECISION_BURST_SIZE` at least 1 when `DECISION_RATE_LIMIT` is set;
  `CROWDSEC_RESYNC_INTERVAL` 0 or at least 5m.
- `FIREWALL_GROUP_CAPACITY`, `_V4` and `_V6` must be between 1 and 10000, or 0
  for the default.
- `GROUP_NAME_TEMPLATE`, `RULE_NAME_TEMPLATE` and `POLICY_NAME_TEMPLATE` must
  render and include `{{.Index}}`. `{{.Prefix}}` (always empty in 1.x) is no
  longer a field.
- `ZONE_PAIRS` and `CLOUDFLARE_ZONE_PAIRS`: each entry needs exactly one `->`,
  zone names cannot contain commas, `@` needs at least one IP, and an empty
  entry (a stray `;`) is an error.
- `BLOCK_SCENARIO_DURATION_MAP` entries must be `scenario=duration` with a
  positive duration; 1.x skipped malformed entries.
- `BLOCKLIST_URLS`, `WEBHOOK_URL`, `CLOUDFLARE_IPV4_URL` and
  `CLOUDFLARE_IPV6_URL` must be absolute http(s) URLs,
  `BLOCKLIST_REFRESH_INTERVAL` must be positive when feeds are set, and
  `WEBHOOK_EVENTS` accepts only `circuit_breaker_open`,
  `circuit_breaker_close` and `reconcile_drift`, the events 2.0 sends. Later
  releases add events; see
  [Webhook Notifications](CONFIGURATION.md#webhook-notifications) for the
  current list.
- `FIREWALL_CONNECTION_STATES` (new) must be `ALL` or a list of `NEW`,
  `INVALID` and `ESTABLISHED`.

Removed settings: `FIREWALL_FLUSH_CONCURRENCY` logs a warning and has no
effect; `BLOCKLIST_NAME_PREFIX` is ignored. Remove both.

### Behaviour that changes without action

- **Zone block policies match new and invalid connections only**
  (`FIREWALL_CONNECTION_STATES=NEW,INVALID`). 1.x matched all connection
  states, so an established connection from a newly banned address was cut.
  Existing policies are updated on first start. Set
  `FIREWALL_CONNECTION_STATES=ALL` for the 1.x behaviour.
- **Reconcile runs every 10 minutes** (`FIREWALL_RECONCILE_INTERVAL`, was
  off). It restores managed groups and policies edited out of band, so
  addresses added by hand to a `crowdsec-*` group are removed.
- **`/readyz` checks the LAPI** (`HEALTH_CHECK_LAPI=true`, was `false`) with
  an authenticated request, so a wrong `CROWDSEC_LAPI_KEY` makes it return
  503.
- **Active decisions are re-read every hour** (`CROWDSEC_RESYNC_INTERVAL`) to
  recover bans the stream missed. Set 0 to disable.
- **Single-address ranges** (`x/32`, `x/128`) are stored and sent as bare
  addresses, which UniFi accepts. Bans stored as host prefixes are rekeyed once
  on first start, with a warning that includes the count (`rekeyed bans stored
  as /32 or /128 host prefixes…`). Those bans were not enforced by 1.x.
- **Stored bans are cleaned up at startup**: whitelisted, private and overly
  broad bans are lifted. Ranges broader than `/8` (IPv4) or `/32` (IPv6) are
  never banned, and whitelist and private checks now catch overlapping ranges.
- **Blocklist feeds**:
  - A failed fetch, or a 200 with no valid entries, keeps the feed's bans until
    `BAN_TTL` has passed since its last good fetch.
  - Feed entries now go through `BLOCK_WHITELIST` and the private-range checks.
  - Lines with an inline `#` or `;` comment are read (Spamhaus DROP).
  - A feed is capped at 16 MiB and 250,000 entries, and redirects are limited
    to 3, never to plain HTTP or to private or loopback addresses.
- **Durations**: a `BLOCK_SCENARIO_DURATION_MAP` override is no longer capped
  by `BAN_TTL`; the longest matching key wins; both `,` and `;` separate
  entries. `ban --duration 0` now bans for `BAN_TTL` instead of permanently,
  and longer durations are capped at `BAN_TTL`.
- **Unbans** from CrowdSec skip the ban-time filters, so a ban applied before a
  filter change can still be lifted.
- **`healthcheck`** reads only `HEALTH_ADDR`, so it works on systemd hosts
  without the full environment.
- **Metrics**: `crowdsec_unifi_decision_queue_depth` (never set) is removed;
  `crowdsec_unifi_unsynced_ips` and `crowdsec_unifi_shard_create_failures_total`
  are new.
- **Logs**: duration fields are strings such as `"1m0s"` instead of numbers,
  feed and webhook URLs are redacted, and CrowdSec client messages carry
  `"component":"crowdsec-client"`.
