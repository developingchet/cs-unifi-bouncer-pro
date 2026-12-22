# Configuration Reference

All configuration is provided through environment variables (or `_FILE` variants for secrets and zone pairs). Copy `.env.example` from the repository to `.env` and edit as needed. Values wrapped in one pair of matching single or double quotes are unquoted, because Docker's `--env-file` passes quotes through. This applies to every setting, including the contents of `_FILE` files; a list such as `CROWDSEC_ORIGINS="crowdsec,lists"` is unquoted as a whole before it is split, and each element is unquoted again (`'crowdsec','lists'`).

Write comments on lines of their own. Docker Compose strips a `# ...` behind a value, but `docker run --env-file` and systemd keep it as part of the value.

A boolean or duration set to an empty value (`UNIFI_VERIFY_TLS=`) uses its default, as if it were not set. So do `METRICS_ADDR`, `DATA_DIR`, `DECISION_BURST_SIZE` and `ABUSEIPDB_REPORT_DAILY_LIMIT`.

`UNIFI_API_KEY`, `UNIFI_USERNAME`, `UNIFI_PASSWORD`, `CROWDSEC_LAPI_KEY` and `ABUSEIPDB_API_KEY` support Docker secrets and Kubernetes secrets via the `_FILE` suffix: set the variable to the path of a file containing the secret, and the application reads and trims its contents at startup.

```bash
# Direct value
UNIFI_PASSWORD=mypassword

# Via file (Docker secrets / Kubernetes secrets)
UNIFI_PASSWORD_FILE=/run/secrets/unifi_password
```

`ZONE_PAIRS_FILE`, `EGRESS_ZONE_PAIRS_FILE` and `CLOUDFLARE_ZONE_PAIRS_FILE` read the zone pairs from a file in the same way. Each line holds one pair (or a list in the variable's own syntax); blank lines and lines starting with `#` are skipped. A file setting takes precedence over the plain variable. The files are read again on SIGHUP, which is how pairs change without a restart; mount the directory that holds the file rather than the file itself, and on Kubernetes do not use `subPath` (see [SIGHUP Hot-Reload](../README.md#sighup-hot-reload)).

A SIGHUP applies only the zone pair settings. It reads the whole configuration again, so a setting that fails validation, such as a `_FILE` secret that cannot be read, refuses the reload with `SIGHUP: reload config failed` and keeps the running pairs. Every other setting, including a rotated `_FILE` secret, takes effect only after a restart; the reload logs the names of those that changed (`SIGHUP: changed settings take effect only after a restart`).

```text
# /config/zone-pairs
External->Dmz:80,443
External->Internal@192.168.1.10
```

---

## Table of Contents

- [UniFi Controller Connection](#unifi-controller-connection)
- [UniFi Sites](#unifi-sites)
- [Firewall Mode](#firewall-mode)
- [Object Naming Templates](#object-naming-templates)
- [Legacy Firewall Mode](#legacy-firewall-mode)
- [Zone-Based Firewall Mode](#zone-based-firewall-mode)
- [Cloudflare Whitelist](#cloudflare-whitelist)
- [CrowdSec LAPI](#crowdsec-lapi)
- [Decision Filtering](#decision-filtering)
- [Decision Rate Limiting](#decision-rate-limiting)
- [Session Management](#session-management)
- [Storage](#storage)
- [Ban History](#ban-history)
- [External Blocklists](#external-blocklists)
- [AbuseIPDB Blocklist](#abuseipdb-blocklist)
- [AbuseIPDB Reporting](#abuseipdb-reporting)
- [Webhook Notifications](#webhook-notifications)
- [Operational](#operational)
- [Removed and Renamed Settings](#removed-and-renamed-settings)

---

## UniFi Controller Connection

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `UNIFI_URL` | — | **Yes** | Controller URL including scheme, e.g. `https://192.168.1.1` or `https://unifi.local:8443`. Must not contain a username or password (`https://user:pass@host` stops startup); use `UNIFI_USERNAME`/`UNIFI_PASSWORD` instead. |
| `UNIFI_API_KEY` | — | One of API key or user/pass | UniFi API key. Takes precedence over username/password. `_FILE` variant supported. Keys are created under Settings > Control Plane > Integrations, which UniFi OS consoles and UniFi OS Server provide; the standalone self-hosted Network Application (10.6 and earlier) has no such page, so use a username and password there (legacy mode). Required on UniFi Network 11 and later, which run every site on the zone-based firewall. |
| `UNIFI_USERNAME` | — | One of API key or user/pass | Local admin username. `_FILE` variant supported. |
| `UNIFI_PASSWORD` | — | One of API key or user/pass | Local admin password. `_FILE` variant supported. |
| `UNIFI_VERIFY_TLS` | `true` | No | Verify the controller's TLS certificate. Use `UNIFI_CA_CERT` for a private CA. With `false` and an `https://` URL, startup and `validate` print a warning that the certificate is not validated. |
| `UNIFI_CA_CERT` | — | No | Path to a PEM CA certificate for self-signed controller certs. Validation fails when the file cannot be read (`UNIFI_CA_CERT: cannot read <path>: ...`) or holds no PEM certificate. |
| `UNIFI_HTTP_TIMEOUT` | `120s` | No | HTTP request timeout for UniFi API calls. Must be greater than 0. |
| `UNIFI_API_DEBUG` | `false` | No | Log each UniFi API call's method, URL, status and timing, plus connection trace events (DNS, connect, TLS handshake, first response byte). Logged at `debug` level only, so it also needs `LOG_LEVEL=debug` or `trace`; startup warns when the level hides it. Headers, cookies, CSRF tokens, API keys and request/response bodies are never logged, and the login request is not traced. |
| `UNIFI_REQUIRE_HTTPS` | `true` | No | Refuses to start if `UNIFI_URL` uses `http://`. Set to `false` explicitly to allow a plaintext controller connection. |
| `UNIFI_DIAL_IPV6` | `false` | No | Let the controller client dial IPv6 as well as IPv4. Set to `true` only if your controller is reachable over IPv6 with a working network path. This is separate from `FIREWALL_ENABLE_IPV6`, which decides whether IPv6 addresses are banned. `ENABLE_IPV6` is the deprecated name of this setting: it still works when `UNIFI_DIAL_IPV6` is unset, and logs a deprecation warning at startup. |

### Authentication priority

API key authentication is preferred. If `UNIFI_API_KEY` is set, username/password fields are ignored. The key is sent with every request, so there is no login session to expire or rate-limit.

Username/password authentication supports legacy firewall mode only. The zone-based firewall and the Cloudflare whitelist use the UniFi integration API, which rejects session logins, so they require `UNIFI_API_KEY`. UniFi Network 11 and later apply only the zone-based firewall, so a username and password cannot manage them.

### Controller type

The bouncer supports both UniFi OS consoles (UDM, UCG, Cloud Key Gen2+, UniFi OS Server) and the self-hosted UniFi Network Application (Docker images such as `linuxserver/unifi-network-application`, or a package install). It detects which one `UNIFI_URL` points at on startup and logs it as `"layout":"unifi-os"` or `"layout":"standalone"`. The two use different login paths (`/api/auth/login` and `/api/login`) and API prefixes. Self-hosted controllers usually listen on port 8443, e.g. `UNIFI_URL=https://unifi.local:8443`. The standalone Network Application ends at 10.6; UniFi Network 11 runs only on UniFi OS consoles and UniFi OS Server.

The startup log also reports the controller's release, read from the integration API's `/integration/v1/info` with an API key or from the site's `stat/sysinfo` with a username and password: `detected UniFi Network version` with `network_version` and `zone_only` (true from Network 11). `diagnose` shows it in the `unifi_version` row. If it cannot be read, startup logs a warning and continues.

---

## UniFi Sites

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `UNIFI_SITES` | `default` | No | Comma-separated list of UniFi site names (the short name from the controller URL, such as `default`, not the display name). Bans are applied to **all** listed sites simultaneously. Startup stops with the list of available sites when a configured site is not on the controller. |
| `UNIFI_SITES_EXCLUDE` | — | No | Comma-separated site names to exclude when `UNIFI_SITES_AUTO=true`. Has no effect when sites are specified manually via `UNIFI_SITES`. Startup fails if it excludes every discovered site. |
| `UNIFI_SITES_AUTO` | `false` | No | Automatically discover all sites from the controller and apply bans to every site except those listed in `UNIFI_SITES_EXCLUDE`. When `true`, `UNIFI_SITES` is ignored. |

Site names are the internal short names (visible in the URL when logged into the controller), not display names. The default site is named `default`.

```bash
# Single site (most deployments)
UNIFI_SITES=default

# Multiple sites
UNIFI_SITES=default,homelab,iot
```

---

## Firewall Mode

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `FIREWALL_MODE` | `auto` | No | `auto`, `legacy`, or `zone`. `auto` checks each site for firewall zones on startup: with an API key it asks the integration API; with username/password it reads the site's zone list. A site without zones uses legacy mode. A site with zones but no API key stops startup with an error asking for `UNIFI_API_KEY` (or, on UniFi Network 10.x and earlier, `FIREWALL_MODE=legacy`). On UniFi Network 11 and later, legacy mode stops startup, whether set or detected. |
| `FIREWALL_BLOCK_ACTION` | `drop` | No | Action of legacy rules: `drop` or `reject`. Zone block policies always use `BLOCK`. |
| `FIREWALL_ENABLE_IPV6` | `true` | No | Create separate IPv6 firewall groups and rules. Distinct from `UNIFI_DIAL_IPV6` which controls HTTP client IPv6 dialing. With `false`, IPv6 decisions are ignored. Setting it to `false` stops IPv6 enforcement: startup removes the IPv6 rules or policies but leaves the IPv6 groups and their members, so setting it back to `true` restores them. Run `drain` to remove the groups too. |
| `FIREWALL_API_SHARD_DELAY` | `250ms` | No | Pause before structural writes: before each legacy rule create after the first, before creating the rule or policies for a newly created shard, and before deleting a pruned or drained group. Group membership updates (`PUT`) are not delayed. Gives the UDM time to finish regenerating its ruleset between structural changes. Set `0` to disable; negative values are rejected. |
| `FIREWALL_LOG_DROPS` | `false` | No | Enable logging on managed firewall rules and zone policies. Existing zone policies are updated on reconcile. |
| `FIREWALL_CONNECTION_STATES` | `NEW,INVALID` | No | Connection states matched by zone block policies. Allowed values: `NEW`, `INVALID`, `ESTABLISHED`, or `ALL` for unrestricted matching. `ALL` can block replies to outbound connections. |
| `FIREWALL_RECONCILE_ON_START` | `true` | No | Run a full reconcile on startup, once the first CrowdSec stream batch has been applied |
| `FIREWALL_RECONCILE_INTERVAL` | `10m` | No | Periodically repair shard membership (including groups edited by hand in UniFi) and missing policies/rules. Each reconcile first re-checks the sites loaded in legacy mode, and the bouncer exits for its restart policy to start it in zone mode once the controller runs UniFi Network 11 or `auto` finds zones (see [Firewall mode details](#firewall-mode-details)). Set `0s` to disable periodic reconcile and the re-check; negative values are rejected. |

### Shard management and sync

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `SYNC_INTERVAL` | `30s` | No | Retry interval for dirty shard flushes that failed after a decision batch. Shards are also flushed immediately after every decision batch. Minimum: `5s`. |
| `SHARD_LIMIT` | `10000` | No | Maximum IPs per shard in both modes: Traffic Matching Lists in zone mode and firewall groups in legacy mode, 1 to 10000. When a shard is full, a new shard (group plus its rule or zone policies) is created automatically; no IPs are dropped. Lowering the limit takes effect on restart: members beyond it move from existing shards into new ones. UniFi integration v1 supports up to 10,000 items per TML. |
| `SHARD_LIMIT_V4` | — | No | Maximum IPs per IPv4 shard, 1 to 10000. `0` or unset uses `SHARD_LIMIT`; a value above `SHARD_LIMIT` is capped at it. |
| `SHARD_LIMIT_V6` | — | No | Maximum IPs per IPv6 shard, 1 to 10000. `0` or unset uses `SHARD_LIMIT`; a value above `SHARD_LIMIT` is capped at it. |
| `SHARD_MERGE_THRESHOLD` | `0` | No | IPs at or below this count make a shard eligible for consolidation into another shard. `0` = auto (50% of `SHARD_LIMIT`). `-1` disables rebalancing. A merge fills the other shards to at most 95% of their capacity. |
| `CIRCUIT_BREAKER_THRESHOLD` | `5` | No | Consecutive controller failures before the circuit breaker opens and suspends syncs. A failed shard write counts unless the controller answered 400 or 429; a failed reconcile read or policy or rule check counts when it suggests the controller is unreachable or failing (a transport error, a timeout, a 5xx or a 401), not when it answers 400, 404, 409 or 429. Must be at least 1. |
| `CIRCUIT_BREAKER_RESET_INTERVAL` | `60s` | No | How long the open breaker waits before allowing a probe request (half-open). Must be greater than 0. |

`FIREWALL_GROUP_CAPACITY`, `FIREWALL_GROUP_CAPACITY_V4` and `FIREWALL_GROUP_CAPACITY_V6` are the deprecated names of the shard limits. They still work, and each logs a deprecation warning at startup. A family's capacity is the first of these that is set and non-zero, capped at `SHARD_LIMIT`: `SHARD_LIMIT_V4` (or `_V6`), then `FIREWALL_GROUP_CAPACITY_V4` (or `_V6`), then `FIREWALL_GROUP_CAPACITY`. With none of them set, a family uses `SHARD_LIMIT`.

### Firewall mode details

**`auto`** (recommended): The bouncer checks each site for firewall zones at startup. A site that has zones uses zone mode; a site without them, or a controller without the zone API, uses legacy mode. If the probe fails for any other reason, startup stops instead of guessing a mode. UniFi Network 11 and later move every site to the zone-based firewall, so a site there without zones (no UniFi gateway adopted) stops startup rather than falling back to legacy rules that would not be applied. The mode is not logged as such: a zone-mode site logs `zone discovery complete`, and `diagnose` shows each site's mode in its `firewall_mode[<site>]` row.

**`legacy`**: Creates drop rules in `LEGACY_RULESET_V4`/`LEGACY_RULESET_V6` (`WAN_IN` and `WANv6_IN`) that reference managed address-group shards. Works with UniFi Network 10.x and earlier, on sites that have not moved to the zone-based firewall. Refused on UniFi Network 11 and later, which ignore these rules.

**`zone`**: Creates zone-based firewall policies for each pair in `ZONE_PAIRS` and `EGRESS_ZONE_PAIRS`. Requires a site on the zone-based firewall and `UNIFI_API_KEY`: zone policies are managed through the integration API, which does not accept a username and password, so validation rejects `FIREWALL_MODE=zone` without a key. `ZONE_PAIRS` must name at least one pair.

**Switching while running:** the mode is chosen when the bouncer starts. Each periodic reconcile re-checks the sites loaded in legacy mode, and when the controller now runs UniFi Network 11, or `auto` now finds zones on the site, the bouncer logs `firewall mode changed` and exits with an error so its restart policy starts it in zone mode. Without a restart policy (`restart: unless-stopped`, `Restart=on-failure`, a Kubernetes Deployment) it stays stopped and blocks nothing until started again. In zone mode it then removes the zone policies the controller converted from its legacy rules, once its own block policies cover the same lists. See [Upgrading the controller to UniFi Network 11](UPGRADING.md#upgrading-the-controller-to-unifi-network-11).

### Group capacity and sharding

UniFi firewall groups (legacy mode) and Traffic Matching Lists (zone mode) hold at most 10,000 entries. When the number of banned IPs exceeds a shard's capacity, the bouncer creates additional shards (e.g. `crowdsec-block-v4-0`, `crowdsec-block-v4-1`, ...) and matching rules or policies for each.

IPs are distributed across shards using **bin-packing**: each shard is filled to capacity before a new shard is created. As bans expire, a shard at or below `SHARD_MERGE_THRESHOLD` is merged into the others and deleted, which keeps the number of firewall objects small.

After every CrowdSec decision batch, all dirty shards are written to the controller with one `PUT` each, so the changes of a whole batch cost one request per shard. A shard whose write fails stays dirty and is retried at the next `SYNC_INTERVAL` tick. See [Shards and Syncing](DESIGN.md#shards-and-syncing) for the sync cycle and the circuit breaker.

---

## Object Naming Templates

The bouncer uses Go templates for all managed UniFi object names. This allows multiple bouncer instances to coexist without naming conflicts.

| Variable | Default | Description |
|----------|---------|-------------|
| `GROUP_NAME_TEMPLATE` | `crowdsec-block-{{.Family}}-{{.Index}}` | Name template for firewall address groups. The classic firewall API refuses a group name longer than 64 characters, so with `FIREWALL_MODE=legacy`, validation fails when the name of the first shard (index `0`, on each site in `UNIFI_SITES`, or `default` with `UNIFI_SITES_AUTO`) is longer; with `auto` it logs a warning instead, as sites on the zone-based firewall name traffic matching lists, which accept names of up to 1000 characters, as do zone policies. A name that passes 64 characters only at a higher index is refused when that shard is created, which logs an error and fires `shard_create_failed`. |
| `RULE_NAME_TEMPLATE` | `crowdsec-drop-{{.Family}}-{{.Index}}` | Name template for legacy firewall rules |
| `POLICY_NAME_TEMPLATE` | `crowdsec-policy-{{.SrcZone}}-{{.DstZone}}-{{.Family}}-{{.Index}}` | Name template for zone firewall policies |
| `OBJECT_DESCRIPTION` | `Managed by cs-unifi-bouncer-pro. Do not edit manually.` | Description set on all managed objects |

### Template variables

| Variable | Type | Description |
|----------|------|-------------|
| `.Family` | string | `v4` or `v6` |
| `.Index` | int | Shard index, starting at `0` |
| `.Site` | string | UniFi site name |
| `.SrcZone` | string | Source zone name (zone mode only) |
| `.DstZone` | string | Destination zone name (zone mode only) |

Each template is rendered at startup. Startup fails if a template cannot be rendered (for example it references an unknown field such as `{{.Foo}}`), renders an empty name, or does not include `{{.Index}}`: without the index every shard would get the same name and a second shard could never be created.

### Multi-instance example

Two bouncer instances can manage the same UniFi site only if their name templates differ. The templates are the only thing that tells one instance's groups, rules and policies from the other's; an instance adopts any object whose name its templates render, and deletes the ones its database no longer expects. Give every instance distinct `GROUP_NAME_TEMPLATE`, `RULE_NAME_TEMPLATE` and `POLICY_NAME_TEMPLATE` values, with a literal prefix that is not shared:

```bash
# Instance A (production)
GROUP_NAME_TEMPLATE=crowdsec-prod-{{.Family}}-{{.Index}}
RULE_NAME_TEMPLATE=crowdsec-prod-drop-{{.Family}}-{{.Index}}
POLICY_NAME_TEMPLATE=crowdsec-prod-policy-{{.SrcZone}}-{{.DstZone}}-{{.Family}}-{{.Index}}

# Instance B (staging)
GROUP_NAME_TEMPLATE=crowdsec-staging-{{.Family}}-{{.Index}}
RULE_NAME_TEMPLATE=crowdsec-staging-drop-{{.Family}}-{{.Index}}
POLICY_NAME_TEMPLATE=crowdsec-staging-policy-{{.SrcZone}}-{{.DstZone}}-{{.Family}}-{{.Index}}
```

The per-pair port and destination-IP filter lists (`crowdsec-ports-*`, `crowdsec-dstips-*`), the temporary copies made while a policy is replaced (`crowdsec-policy-stage-*`) and the Cloudflare whitelist objects (`crowdsec-whitelist-cloudflare-*`) have fixed names that the templates do not change. Use port or destination-IP filters in `ZONE_PAIRS` or `EGRESS_ZONE_PAIRS`, and `CLOUDFLARE_WHITELIST_ENABLED`, on only one instance per site.

At startup the bouncer logs a warning when the controller holds groups or lists named like its own that its database has no record of; see [Troubleshooting](TROUBLESHOOTING.md#log-warns-that-objects-exist-that-the-database-has-no-record-of).

"Not shared" includes one prefix that begins with another. The part of `POLICY_NAME_TEMPLATE` or `RULE_NAME_TEMPLATE` before its first variable is what marks an unrecorded policy or rule as the instance's own, so an instance with the default prefix `crowdsec-policy-` deletes the policies of one that uses `crowdsec-policy-dmz-`. When two instances share a site, change the templates of both, as above.

**Warning**: Changing templates in a running deployment renames managed objects. The bouncer will recreate them with the new names and may lose track of objects created under the old names. Plan renames carefully.

---

## Legacy Firewall Mode

These settings apply only when `FIREWALL_MODE=legacy` or when `auto` detects a legacy controller.

| Variable | Default | Description |
|----------|---------|-------------|
| `LEGACY_RULE_INDEX_START_V4` | `22000` | Starting rule index for IPv4 drop rules (WAN_IN). Higher numbers = lower priority. Must be between 1 and 99999. |
| `LEGACY_RULE_INDEX_START_V6` | `27000` | Starting rule index for IPv6 drop rules (WANv6_IN). Must be between 1 and 99999. |
| `LEGACY_RULESET_V4` | `WAN_IN` | IPv4 ruleset to attach drop rules to: `WAN_IN`, `WAN_OUT`, `WAN_LOCAL`, `LAN_IN`, `LAN_OUT`, `LAN_LOCAL`, `GUEST_IN`, `GUEST_OUT` or `GUEST_LOCAL`. |
| `LEGACY_RULESET_V6` | `WANv6_IN` | IPv6 ruleset to attach drop rules to: `WANv6_IN`, `WANv6_OUT`, `WANv6_LOCAL`, `LANv6_IN`, `LANv6_OUT`, `LANv6_LOCAL`, `GUESTv6_IN`, `GUESTv6_OUT` or `GUESTv6_LOCAL`. |

Rules are indexed sequentially from the start value across shards: `22000`, `22001`, `22002`, ... When another rule of the ruleset holds one of these indexes, the shard's rule uses the next free index below the start value until its own is free again.

These settings are validated with `FIREWALL_MODE=legacy` and `auto`, and ignored with `zone`.

Changing `FIREWALL_BLOCK_ACTION` or a ruleset updates the rules of the current shards at the next startup or reconcile. A rule that keeps the old action or ruleset, because its database record was lost, is not removed by the orphan sweep, which leaves alone rules it could not have created; it is deleted when its shard's group is pruned or drained, so it never keeps `drain` from deleting the group.

---

## Zone-Based Firewall Mode

These settings apply only when `FIREWALL_MODE=zone` or when `auto` detects a zone-capable controller.

| Variable | Default | Description |
|----------|---------|-------------|
| `ZONE_PAIRS` | `External->Dmz` | Zone pairs in `src[:sport,...]->dst[:dport,...][@dstIP,...]` format. Use commas between simple pairs; use semicolons between pairs when ports or destination IPs contain commas. Ambiguous strings fail validation. A block policy is created for each pair, shard and address family, with the shard list as its source filter. Zone names are auto-resolved to UUIDs at startup via the integration v1 API. Standard UUIDs and MongoDB ObjectIDs are also accepted. Optional port lists and `@ip1,ip2,...` scope each policy. An empty value is rejected when `FIREWALL_MODE=zone`, and a SIGHUP reload with an empty value is ignored, because an empty set would delete every block policy. Each `src->dst` pair may appear only once for a site, because its policies and filter lists are named after its zones: put all its ports in one entry (`External->Internal:80,443`), not one entry per port. A `site/` prefix limits a pair to one site (see [Pairs for one site](#pairs-for-one-site)). `ZONE_PAIRS_FILE` variant supported; pairs read from a file can change on SIGHUP. |

```bash
# Named zones (auto-resolved at startup) — no port filter (any port)
ZONE_PAIRS=External->Internal

# Multiple pairs
ZONE_PAIRS=External->Internal,External->IoT

# Restrict block policies to specific destination ports only
ZONE_PAIRS=External->Internal:80,443

# Separate source and destination port filters
ZONE_PAIRS=External:81,8443->Internal:80,443

# Scope to a specific destination subnet (any port)
ZONE_PAIRS=External->Dmz@10.0.1.0/24

# Destination port + destination IP filter combined
ZONE_PAIRS=External->Internal:443@10.0.0.5,10.0.0.6

# Multiple pairs — second scoped to a destination subnet
ZONE_PAIRS=External->Dmz;External->Internal@10.0.0.0/24

# Pass through UUIDs directly (standard 8-4-4-4-12 format)
ZONE_PAIRS=aaaaaaaa-0000-4000-8000-aaaaaaaaaaaa->bbbbbbbb-0000-4000-8000-bbbbbbbbbbbb
```

Zone names are case-sensitive and must match the names shown in Settings → Firewall → Zones. If a zone name cannot be found at startup the bouncer exits with an error listing the available zones. A configured zone with an explicitly empty network list also stops startup or reload; External and Gateway do not require network membership.

### Pairs for one site

Without a prefix, every pair applies to every site in `UNIFI_SITES`. When sites name their zones differently, prefix a pair with the site's short name (as in `UNIFI_SITES`) and a slash:

```
[site/]src[:sport,...]->dst[:dport,...][@dstIP,...]
```

A site with at least one prefixed pair in a setting uses only its own pairs from that setting; every other site uses the pairs without a prefix. `ZONE_PAIRS`, `EGRESS_ZONE_PAIRS` and `CLOUDFLARE_ZONE_PAIRS` are resolved separately, so a site may have its own `ZONE_PAIRS` pairs and still use the shared `EGRESS_ZONE_PAIRS`.

```bash
UNIFI_SITES=default,branch

# default uses External->Dmz; branch uses its own two pairs
ZONE_PAIRS=External->Dmz;branch/Wan->Lan;branch/Wan->Iot:22,23

# both sites block egress from their DMZ, under each site's zone names
EGRESS_ZONE_PAIRS=default/Dmz->External;branch/Servers->Wan
```

The same pairs in a `ZONE_PAIRS_FILE`:

```
# head office: the unprefixed pairs
External->Dmz
# branch office
branch/Wan->Lan
branch/Wan->Iot:22,23
```

A prefix that names a site not in `UNIFI_SITES` fails validation. A site left without a `ZONE_PAIRS` pair fails validation with `FIREWALL_MODE=zone` (`ZONE_PAIRS leaves site "branch" without a zone pair; add a pair without a site prefix or one starting with "branch/"`); with `auto`, once a `ZONE_PAIRS` pair has a prefix, the same text is a startup warning ending `; if the site uses the zone-based firewall it will not start`, because a site on the classic firewall needs no pair. With `UNIFI_SITES_AUTO=true` the sites are known only after discovery, so an unknown prefix logs a warning at startup and its pairs apply to no site. At startup, and after each SIGHUP reload, the bouncer logs the pairs each site uses (`zone pairs for site`), and `validate` prints one `zone_pairs[site]` row per site when a setting has prefixes. A SIGHUP that changes one site's pairs adds and removes only that site's policies; each site's orphan sweep looks only at its own policies. Duplicate pairs in `ZONE_PAIRS`, `EGRESS_ZONE_PAIRS` and `CLOUDFLARE_ZONE_PAIRS` are checked per site: a pair may appear once without a prefix and once more for a site.

### Port filtering for zone pairs

`ZONE_PAIRS`, `EGRESS_ZONE_PAIRS` and `CLOUDFLARE_ZONE_PAIRS` support an optional port list appended to either zone name using a colon separator:

```
src[:sport1,sport2,...]->dst[:dport1,dport2,...]
```

When a port list is provided, the bouncer creates a separate PORTS Traffic Matching List for that direction and attaches it to the corresponding firewall policy as a port filter. Ports must be integers in the range 1–65535.

| Example | Effect |
|---------|--------|
| `External->Internal` | Match all ports (no filter) |
| `External->Internal:80,443` | Match only destination ports 80 and 443 |
| `External:81,8443->Internal` | Match only source ports 81 and 8443 |
| `External:81,8443->Internal:80,443` | Match source ports 81/8443 **and** destination ports 80/443 |

Port TMLs are named `crowdsec-ports-src-{Src}-{Dst}` and `crowdsec-ports-dst-{Src}-{Dst}` (block policies; `crowdsec-ports-src-egress-{Src}-{Dst}` and so on for egress pairs) or `crowdsec-whitelist-cloudflare-srcports-{Src}-{Dst}` and `crowdsec-whitelist-cloudflare-dstports-{Src}-{Dst}` (Cloudflare ALLOW policies). Block policy port lists are created or updated at startup alongside the zone cache, Cloudflare ones at each whitelist sync.

### Destination IP filtering for zone pairs

An optional `@ip1,ip2,...` suffix on the **destination side** of a zone pair scopes the block policy to specific destination hosts or subnets:

```
src[:sport,...]->dst[:dport,...][@dstIP1,dstIP2,...]
```

`@` may only appear once per pair and must follow the optional port list. Each entry is an IPv4 or IPv6 address or CIDR (`10.0.0.5`, `10.0.1.0/24`, `2001:db8::/32`). An invalid IP or CIDR is rejected at startup.

| Example | Effect |
|---------|--------|
| `External->Dmz@10.0.1.0/24` | Block traffic destined for `10.0.1.0/24` only |
| `External->Internal:443@10.0.0.5` | Block only destination port 443 **and** destination host `10.0.0.5` |
| `External:80->Internal@10.0.0.0/24` | Match source port 80, block only traffic destined for `10.0.0.0/24` |
| `External->Dmz;External->Internal@10.0.0.0/24` | First pair unrestricted; second scoped to subnet |

IPv4 and IPv6 destination IPs are split into separate Traffic Matching Lists (`crowdsec-dstips-v4-{Src}-{Dst}` and `crowdsec-dstips-v6-{Src}-{Dst}`), and each policy uses the list of its own family. When the destination IPs are all one family, the pair gets policies for that family only: UniFi rejects a policy whose destination list is of the other family (HTTP 500), and traffic of that family cannot reach those destinations anyway. A policy of the other family left from an earlier version or configuration is removed. The same applies to Cloudflare ALLOW policies. The UniFi PUT endpoint drops port and destination filters, so a filtered policy is never updated in place: any change to it, including its filters, replaces it with a new policy.

### Egress blocking

`ZONE_PAIRS` policies match banned addresses as the **source**, so banned hosts cannot reach yours, but your hosts can still connect out to them. A compromised host in a DMZ or IoT zone can then still call back to an address CrowdSec has banned, for example to open a reverse shell, fetch a payload or check in. Egress pairs close that path. Their block policies match the same ban lists as the **destination**.

```mermaid
flowchart LR
    list["Shard list<br/>crowdsec-block-v4-0"]
    list -->|"source filter"| inbound["ZONE_PAIRS External->Dmz<br/>crowdsec-policy-External-Dmz-v4-0"]
    list -->|"destination filter"| egress["EGRESS_ZONE_PAIRS Dmz->External<br/>crowdsec-policy-egress-Dmz-External-v4-0"]
    inbound -->|"blocks"| in["Banned address -> host in Dmz"]
    egress -->|"blocks"| out["Host in Dmz -> banned address"]
```

Both kinds of pair reference the same shard lists; only the side of the policy that carries the list differs.

| Variable | Default | Description |
|----------|---------|-------------|
| `EGRESS_ZONE_PAIRS` | — | Zone pairs in `src[:sport,...]->dst[:dport,...]` format, for example `Dmz->External;IoT->External`. A block policy is created for each pair, shard and address family, with the shard list as its destination filter. Port lists work as in `ZONE_PAIRS`. A destination IP list (`@...`) is rejected, because the ban list is the destination filter. Requires the zone-based firewall and `UNIFI_API_KEY`; validation rejects it with `FIREWALL_MODE=legacy`, and with `FIREWALL_MODE=auto` a site that resolves to legacy mode logs a warning that it has no effect there. Each pair may appear only once for a site. A `site/` prefix limits a pair to one site (see [Pairs for one site](#pairs-for-one-site)). `EGRESS_ZONE_PAIRS_FILE` variant supported. Reloaded on SIGHUP together with `ZONE_PAIRS`. |
| `EGRESS_CONNECTION_STATES` | `NEW` | Connection states matched by egress block policies. Same values as `FIREWALL_CONNECTION_STATES`. The default matches only new connections, so replies to inbound connections that `ZONE_PAIRS` allows are never cut. |

```bash
# Stop the DMZ and IoT zones from connecting to banned addresses
EGRESS_ZONE_PAIRS=Dmz->External;IoT->External

# Only outbound web traffic
EGRESS_ZONE_PAIRS=IoT->External:80,443
```

Egress pairs reuse the inbound shards and lists, so they need no extra groups, but each pair adds one policy per shard and family: with 13 v4 shards, two egress pairs add 26 policies. Egress policies are named with `egress-` after the policy prefix (`crowdsec-policy-egress-Dmz-External-v4-0` for `Dmz->External` with the default template), and their port lists with `egress-` after the list prefix (`crowdsec-ports-dst-egress-IoT-External`), so they never collide with an inbound pair over the same zones. The `crowdsec_unifi_zone_block_policies` metric counts the policies per site and direction (`inbound` or `egress`).

The controller evaluates policies in order, and an ALLOW policy for the same zones that comes before an egress block lets its traffic through to banned addresses. The bouncer logs a warning naming each such ALLOW (`an ALLOW policy is evaluated before an egress block policy for the same zones`) and repeats it only when the set changes. It cannot fix the order itself, because recreating its block would move it further back. Move the ALLOW after the block policies in the UniFi policy list.

---

## Cloudflare Whitelist

When enabled, the bouncer periodically fetches current Cloudflare IP ranges and maintains ALLOW policies in UniFi so that Cloudflare traffic is never blocked by the CrowdSec block policies. UniFi evaluates the bouncer's policies in creation order. When an ALLOW policy is created after the block policies of its zone pair already exist, the bouncer recreates those block policies so the ALLOW is evaluated first; the block copy is staged before the old one is deleted, so blocking never lapses.

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `CLOUDFLARE_WHITELIST_ENABLED` | `false` | No | Enable the Cloudflare IP whitelist sync. Requires zone mode and `UNIFI_API_KEY`; startup fails with `FIREWALL_MODE=legacy` or without an API key. With `FIREWALL_ENABLE_IPV6=false` only the IPv4 list and ALLOW policies are kept; IPv6 ones from an earlier run are removed, and a pair whose destination IPs are all IPv6 logs a warning, as it then gets no policy. |
| `CLOUDFLARE_REFRESH_INTERVAL` | `168h` | No | How often to re-fetch Cloudflare IP ranges and update the IP TMLs (default: weekly). |
| `CLOUDFLARE_IPV4_URL` | `https://www.cloudflare.com/ips-v4` | No | `https://` URL to fetch the current Cloudflare IPv4 CIDR list. |
| `CLOUDFLARE_IPV6_URL` | `https://www.cloudflare.com/ips-v6` | No | `https://` URL to fetch the current Cloudflare IPv6 CIDR list. |
| `CLOUDFLARE_ZONE_PAIRS` | — | If enabled | Zone pairs in `src[:sport,...]->dst[:dport,...][@dstIP1,dstIP2,...]` format. Required when `CLOUDFLARE_WHITELIST_ENABLED=true`. Use semicolons between pairs when a pair contains comma-separated ports or IPs. Each `src->dst` pair may appear only once for a site. Zones are resolved separately for each site. A `site/` prefix limits a pair to one site (see [Pairs for one site](#pairs-for-one-site)); a site left without a pair has its whitelist policies and lists removed. Filter creation failure prevents a broader ALLOW policy from being created. `CLOUDFLARE_ZONE_PAIRS_FILE` variant supported. Reloaded on SIGHUP while the whitelist runs: a change syncs the whitelist at once, after the `ZONE_PAIRS` reload succeeds. A reload whose pairs name a zone a site does not have is refused, and the zone pairs are kept as well; sites on the classic firewall, which have no zones to check, are skipped by that check. |

A fetched list is applied only if every entry passes validation: IPv4 ranges no broader than a /12, IPv6 ranges no broader than a /29, no private, loopback, link-local, multicast or other non-public ranges, and at most 1000 entries per list. A list that fails validation, or an empty one, is rejected with an error and the ranges from the last successful sync stay in place.

```bash
# Minimal — ALLOW Cloudflare traffic from External to Internal on any port
CLOUDFLARE_WHITELIST_ENABLED=true
CLOUDFLARE_ZONE_PAIRS=External->Internal

# Restrict Cloudflare ALLOW policies to HTTP/HTTPS traffic only
CLOUDFLARE_ZONE_PAIRS=External->Internal:80,443

# Full control — restrict both source and destination ports
CLOUDFLARE_ZONE_PAIRS=External:80,443->Internal:8080,8443

# Scope ALLOW to a specific destination host (e.g. a reverse proxy at 10.0.5.251)
CLOUDFLARE_ZONE_PAIRS=External->Dmz:80,443@10.0.5.251

# Multiple zone pairs
CLOUDFLARE_ZONE_PAIRS=External->Internal,External->DMZ
```

The shared IPv4 and IPv6 source IP TMLs are named `crowdsec-whitelist-cloudflare-v4` and `crowdsec-whitelist-cloudflare-v6`. ALLOW policies are named `crowdsec-whitelist-cloudflare-{Src}-{Dst}-v4` and `crowdsec-whitelist-cloudflare-{Src}-{Dst}-v6`. When destination IP filtering is configured via `@IP`, per-pair destination IP TMLs are also created: `crowdsec-whitelist-cloudflare-dstips-{Src}-{Dst}-v4` and `crowdsec-whitelist-cloudflare-dstips-{Src}-{Dst}-v6`.

Zone names in `CLOUDFLARE_ZONE_PAIRS` are resolved independently of `ZONE_PAIRS` — they do not need to be the same pairs.

---

## CrowdSec LAPI

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `CROWDSEC_LAPI_URL` | `https://crowdsec:8080` | No | URL of the CrowdSec Local API |
| `CROWDSEC_LAPI_KEY` | — | **Yes** | Bouncer API key generated by `cscli bouncers add`. `_FILE` variant supported. |
| `CROWDSEC_LAPI_VERIFY_TLS` | `true` | No | Verify the LAPI's TLS certificate |
| `CROWDSEC_LAPI_CA_CERT` | — | No | CA bundle for a private LAPI certificate. Validation fails when the file cannot be read or holds no PEM certificate. |
| `CROWDSEC_LAPI_ALLOW_HTTP` | `false` | No | Required for non-loopback HTTP; use only on a trusted local network |
| `CROWDSEC_ORIGINS` | — | No | Comma-separated allowed decision origins. Empty = all origins accepted. Example: `crowdsec,lists` |
| `CROWDSEC_POLL_INTERVAL` | `30s` | No | How often to poll the LAPI stream for new decisions. The bouncer asks for every decision on an address, not only the longest one, so an address stays banned while any accepted decision on it is active. A CrowdSec LAPI before 1.4.2 always sends only the longest one per address; with it the resync below finds the others. |
| `CROWDSEC_RESYNC_INTERVAL` | `1h` | No | How often every active decision is re-read from the LAPI (`GET /v1/decisions`) to apply bans the stream skipped and lift bans whose decision is gone. The LAPI stream can miss a decision created in the same second as a poll until the bouncer restarts, and a deletion when something else reads the decisions with the bouncer's key between two polls; this recovers both. An answer of the stream that breaks off is followed by such a re-read within a minute. Nothing is lifted when the list cannot be read in full, and an empty list is acted on only when the next resync finds it empty too. `0` disables; otherwise minimum `5m`. Not run in `DRY_RUN`. |
| `LAPI_METRICS_PUSH_INTERVAL` | `30m` | No | Interval for pushing metrics to LAPI `/v1/usage-metrics`; `0` disables; minimum enforced value is `10m`; negative values are rejected |

---

## Decision Filtering

Decisions from CrowdSec pass through an 8-stage filter pipeline before being enqueued. Each stage that rejects a decision is recorded in the `crowdsec_unifi_decisions_filtered_total` metric.

| Variable | Default | Description |
|----------|---------|-------------|
| `BLOCK_DECISION_TYPES` | `ban` | Comma-separated CrowdSec decision types enforced as bans. A firewall can only block, so a listed type such as `captcha` blocks the address like a ban, through every other stage of the filter. Example: `ban,captcha`. Types are case-insensitive; an entry other than lower-case letters, digits, `_` and `-`, or the word `delete`, stops startup. Leave `ban` in the list unless ban decisions should be ignored. A deletion releases its ban when its type is `ban` or is listed here, so taking a type out of the list leaves the bans it made until they expire. |
| `BLOCK_SCENARIO_EXCLUDE` | — | Comma-separated scenario substrings to skip. Example: `impossible-travel,test` |
| `BLOCK_WHITELIST` | — | Comma-separated IP addresses or CIDR ranges that are never blocked. Add your public WAN IP here; private and CGNAT ranges are skipped automatically. Adding an address takes effect for existing bans on restart (see below). |
| `BLOCK_MIN_DURATION` | — | Ignore ban decisions shorter than this duration. Example: `1h`. Negative values are rejected. Useful to filter out short test decisions. The decision's own duration is checked, before any `BLOCK_SCENARIO_DURATION_MAP` override, so a mapped duration below this minimum still applies. |
| `BLOCK_SCENARIO_DURATION_MAP` | (empty) | Per-scenario ban duration overrides. Comma- or semicolon-separated `key=duration` pairs where the longest matching key wins (equal-length keys resolve alphabetically). A configured override may exceed `BAN_TTL`. Example: `ssh-bf=168h;http-probing=24h`. A malformed entry or non-positive duration stops startup. See [Duration overrides](#duration-overrides). |

### Duration overrides

A `BLOCK_SCENARIO_DURATION_MAP` entry sets how long the ban lasts, counted from when the bouncer receives the decision, whether that is longer or shorter than the decision itself.

- **Longer than the decision**: the ban stays when the decision runs out in CrowdSec. Deleting the decision before its end (`cscli decisions delete`) still lifts the ban at the next poll. The LAPI reports both as a deletion, and the bouncer tells them apart by the time: a decision that ends within a minute of its expected end counts as run out, so deleting one in its last minute does not lift the ban. Neither does a deletion the bouncer learns of only after that end, for example because it was stopped. Once the decision has ended, use the bouncer's `unban` command.
- **Shorter than the decision**: the ban ends at the override, and the periodic resync does not apply it again while CrowdSec still holds the decision. A restart of the bouncer does, for one more override period.

Bans stored by releases before these rules, and decisions without a readable duration, end with their decision.

### Filter pipeline stages

The stage names below are the `stage` label values of `crowdsec_unifi_decisions_filtered_total`.

| Stage | What it rejects |
|-------|----------------|
| `1_action` | Decisions whose type is not in `BLOCK_DECISION_TYPES` (reason `unsupported_action`, or `not_a_ban` for a new decision of type `delete`, or `ban` left out of the list) |
| `2_scenario_exclude` | Scenarios matching any `BLOCK_SCENARIO_EXCLUDE` substring |
| `3_origin` | Origins not in `CROWDSEC_ORIGINS` (when set) |
| `4_scope` | Non-IP/CIDR scopes (ASN, country, etc.) |
| `5_parse` | Decisions missing required fields (reason `missing_field`), invalid or malformed IP addresses (`parse_error`), and ranges broader than `/8` (IPv4) or `/32` (IPv6), which are never banned (`range_too_broad`). The same range limit applies to blocklist entries. |
| `6_private` | Addresses that are not public unicast: RFC 1918, CGNAT (100.64.0.0/10), loopback, link-local, ULA, multicast, and reserved ranges |
| `7_whitelist` | IPs matching `BLOCK_WHITELIST` |
| `8_min_duration` | Bans with a zero or negative duration, and bans shorter than `BLOCK_MIN_DURATION` |

See [Filter Pipeline](DESIGN.md#filter-pipeline) for a diagram of the stages.

Deletions skip stages 2, 3, 6, 7 and 8. A deletion only releases the claim its own decision made, so narrowing `BLOCK_SCENARIO_EXCLUDE`, `CROWDSEC_ORIGINS` or `BLOCK_WHITELIST` does not strand bans applied before the change.

### Stored bans lifted at startup

On startup, stored bans that `BLOCK_WHITELIST` now covers, private addresses, and ranges broader than `/8` (IPv4) or `/32` (IPv6) are deleted from the ban database, and a warning is logged: `lifted stored bans that are whitelisted, private or broader than /8 (IPv4) or /32 (IPv6); reconcile removes them from UniFi`. Reconcile then removes the addresses from UniFi. Adding an address to `BLOCK_WHITELIST` therefore lifts an existing ban on it when the bouncer restarts.

---

## Decision Rate Limiting

> **Deprecated.** These settings will be removed in 3.0. Bans are written to the controller in batches, so pacing decisions only delays them. Setting a limit logs a warning at startup.

A token-bucket rate limiter can throttle how fast decisions are dequeued and applied to UniFi during large ban waves. When the limiter is active, excess decisions are queued and processed as tokens refill. Every decision counts, so an address with several decisions uses several tokens. Only bans are limited; deleted and expired decisions are applied at once, so a restart against a LAPI holding many expired decisions does not stay unready while they are worked through.

| Variable | Default | Description |
|----------|---------|-------------|
| `DECISION_RATE_LIMIT` | `0` | Maximum ban decisions applied per second; deleted and expired decisions are not paced. `0` disables rate limiting (unlimited throughput). |
| `DECISION_BURST_SIZE` | `1000` | Token-bucket burst capacity — the maximum number of decisions that can be processed in a single burst before the rate limit takes effect. Must be at least 1 when `DECISION_RATE_LIMIT` is set; has no effect when `DECISION_RATE_LIMIT=0`. |

```bash
# Allow up to 500 decisions/s with a burst of 2000
DECISION_RATE_LIMIT=500
DECISION_BURST_SIZE=2000
```

---

## Session Management

| Variable | Default | Description |
|----------|---------|-------------|
| `SESSION_REAUTH_MIN_GAP` | `5s` | Minimum time between re-authentication attempts. Prevents thundering herd on 401 responses. Must not be negative. |
| `SESSION_REAUTH_TIMEOUT` | `10s` | Timeout for re-authentication requests. Must be greater than 0. |

When the UniFi controller returns a 401 Unauthorized, only one goroutine performs re-authentication. Others wait for the mutex and skip re-auth if it was completed within `SESSION_REAUTH_MIN_GAP`.

---

## Storage

| Variable | Default | Description |
|----------|---------|-------------|
| `DATA_DIR` | `/data` | Directory for the bbolt database file (`bouncer.db`). Mount as a named Docker volume for persistence. |
| `BAN_TTL` | `168h` | Maximum ban length (default 7 days). When a decision is received, its expiry is capped at `now + BAN_TTL`; this applies to decisions with no duration, an unparseable duration, or one longer than `BAN_TTL`. A `BLOCK_SCENARIO_DURATION_MAP` override is not capped. The janitor lifts expired bans every `JANITOR_INTERVAL` and the unban reaches UniFi at the next sync. If CrowdSec still holds the decision, a restart or the periodic `CROWDSEC_RESYNC_INTERVAL` re-read applies it again for another `BAN_TTL`; a ban that ended by a duration override is only applied again by a restart. `BAN_TTL` also bounds how long a failing blocklist feed keeps its bans, and caps manual `ban --duration`. |

The database contains five bbolt buckets:

| Bucket | Contents |
|--------|---------|
| `bans` | IP → BanEntry (recorded at, expires at, IPv6 flag, claims per source, end of each decision its claim outlives, pending flag) |
| `groups` | Shard cache (UniFi ID, shard index, family, members) |
| `policies` | Zone policy / legacy rule cache |
| `events` | Ban audit trail ring buffer (see [Ban History](#ban-history)) |
| `checkpoints` | Completed startup snapshot, stream pull, site write and feed success times, feed sizes and consecutive failures |

The daemon holds an exclusive lock on `bouncer.db`. `status` works while it runs (see below), and `reconcile`, `ban`, `unban` and `unreport`, run inside its container, ask the running daemon to do the work through `HEALTH_ADDR`. `drain` always opens the file itself, so it needs the daemon stopped first.

---

## Ban History

The `events` ring holds CrowdSec ban transitions and releases, manual bans and successful unbans, and janitor expiries. Feed refreshes and pruning do not emit per-address events. Use the feed checkpoint and import log for those changes. Recording history is best effort and an event alone does not confirm controller enforcement.

| Variable | Default | Description |
|----------|---------|-------------|
| `HISTORY_MAX_EVENTS` | `10000` | Maximum number of audit trail events retained in the ring buffer. Once the limit is reached, the oldest entry is dropped for each new entry written. `0` or a negative value uses the default. |

Each event records the action, available origin and scenario, address and time. The action is `ban`, `unban` or `expire`.

### Querying the audit trail

With the daemon running, execute the CLI inside its container. The summary and address queries use the authenticated local `GET /status/query` endpoint. Full bans and history use a temporary snapshot. With the daemon stopped the CLI reads the database directly.

`status --json` includes `AsOf`, `Live` and `Summary.Freshness`. `startup` is a completed durable startup snapshot, `stream` is the most recent successfully processed stream response, and `write:<site>` records a completed membership write. Idle sync ticks do not refresh site write times. Feed keys use opaque hashes. A zero time means no recorded success.

`status ip 2001:db8::1 --json` shows the exact key followed by containing prefixes, sources and individual expiration times. A CIDR query finds its exact record and broader containing prefixes. `--limit` controls history for the exact canonical key only, from 1 to 200. `Pending` on a match describes local claim processing. A live site can report `pending`, `refused`, `disabled`, `absent` or `acknowledged` from the latest controller listing or successful write. Offline evidence is cached group membership with its saved timestamp. These observations cannot prove packet filtering or detect subsequent out-of-band edits.

### Preview and recovery

Run `reconcile --dry-run` to read the current CLI configuration, resolve auto-discovery and exclusions, and compare the controller with stored keys. It prints one JSON object per site in an array. `Add` and `Remove` contain addresses, `Create`, `Replace` and `Retire` identify policy or rule changes, and `Skipped` explains disabled families or failed reads. A failed site returns a nonzero exit. A locked database requires a local authenticated snapshot. No control POST or firewall write is sent. Username/password authentication can still require login. The preview is a point-in-time comparison. It does not simulate controller refusals, shard rebalancing, Cloudflare synchronization or a later stream update. Inspect removals carefully after volume loss.

Dry-run ban and unban commands refuse handoff to a running daemon. With IPv6 enforcement disabled, automatic sources skip new IPv6 entries. Existing claims may still be removed or expire. Disabled addresses are excluded from the active enforcement path.

```bash
# Show currently active bans (paginated, sortable)
cs-unifi-bouncer-pro status bans --top 20 --sort ip
cs-unifi-bouncer-pro status bans --expiring 1h    # expiring within 1h
cs-unifi-bouncer-pro status bans --expired         # already expired in bbolt

# Show details + history for a specific IP
cs-unifi-bouncer-pro status ip 198.51.100.1

# Show recent audit trail events
cs-unifi-bouncer-pro status history --limit 50
```

All `status` subcommands accept `--data-dir` to point at a non-default database directory.

---

## External Blocklists

The bouncer can periodically fetch plain-text IP/CIDR blocklists from external URLs and apply them as bans. This is useful for integrating threat intelligence feeds that are not distributed via the CrowdSec LAPI.

| Variable | Default | Description |
|----------|---------|-------------|
| `BLOCKLIST_URLS` | — | Comma-separated list of URLs to fetch. Each URL must return a plain-text list with one IP address or CIDR per line. Anything after `#` or `;` is a comment, so annotated feeds such as Spamhaus DROP (`192.0.2.0/24 ; SBL123`) work; only the first field of a line is read. A `/32` or `/128` entry is stored as the bare address. Blank and comment-only lines are ignored. |
| `BLOCKLIST_REFRESH_INTERVAL` | `24h` | How often to re-fetch and re-apply each URL. Each successful fetch sets its bans to expire at `now + 2×BLOCKLIST_REFRESH_INTERVAL`, so an entry the feed drops lapses within two intervals. A failed fetch (error, non-200, or a 200 with no valid entries) extends the bans from the last good fetch instead, for up to `BAN_TTL` since that fetch. |
| `BLOCKLIST_MIN_PREFIX_V4` | `8` | Shortest IPv4 prefix length accepted for a feed entry, from `8` to `32`. A broader range is skipped and counted as skipped in the fetch log. Applies to `BLOCKLIST_URLS` and the AbuseIPDB list, not to CrowdSec decisions. |
| `BLOCKLIST_MIN_PREFIX_V6` | `32` | Shortest IPv6 prefix length accepted for a feed entry, from `32` to `128`. Same scope as the IPv4 setting. |
| `BLOCKLIST_MAX_COVERAGE` | `25` | Largest share of the IPv4 address space, in percent, that one feed may cover, from `1` to `100`. A fetch over the limit fails and keeps the previous bans, so a compromised feed cannot ban most of the internet with many ranges that each pass `BLOCKLIST_MIN_PREFIX_V4`. Overlapping entries count once, after the country filter. Raise it only for a feed that lists very large countries. Same scope as the prefix settings. |

```bash
# Fetch two external threat intelligence feeds every 12 hours
BLOCKLIST_URLS=https://example.com/badips.txt,https://example.net/threatlist.txt
BLOCKLIST_REFRESH_INTERVAL=12h
```

Each feed URL owns a separate ban claim. If CrowdSec or another feed still claims an IP, expiry of one feed's claim does not remove the firewall ban. Feed refreshes extend claim expiry to twice the refresh interval. A failed fetch keeps the feed's current bans (logged as "keeping bans from the last successful fetch"); once a feed has failed for longer than `BAN_TTL`, its bans are no longer extended and expire. Feed imports are logged with entry, new and skipped counts. Logs show only the feed scheme and host. Stored claim sources use an opaque SHA-256 key derived from the full URL and importer kind, so URL path tokens and query credentials are not stored in new claims. On the first start of 2.4 or later, old URL-based claims migrate while preserving their expiry. If multiple configured importers matched the same old claim, its original expiry is retained under an opaque legacy key until a fresh fetch establishes ownership.

A fetch that looks damaged never prunes. A feed with a country filter whose entries are all rejected by that filter (a mistyped code, or a feed that stopped tagging its lines) is treated as a failed fetch and keeps its previous bans. A feed that lists fewer than half the entries it listed on its last full fetch, when that was at least 50, has its entries applied but nothing pruned, and its previous bans are kept as for a failed fetch. After a feed has stayed in either state for `BAN_TTL`, its old bans expire and the smaller list is accepted. The comparison uses the feed's size before the country filter, so narrowing a filter still releases the entries it now excludes.

A feed URL that uses `http://` with a host other than the local one logs a warning at startup, because anyone on the network path can then change what is banned.

A feed may hold at most 250,000 entries and 16 MiB; a larger response fails the fetch and keeps the previous bans. Feed entries pass the same private-range, range-size and `BLOCK_WHITELIST` checks as CrowdSec decisions.

Each feed stores its last successful import time and the number of distinct canonical entries before country filtering. Duplicate lines cannot hide a truncated response. Restarts preserve the shrink guard and the outage window. A failed claim batch stops pruning. Earlier successful batches may remain. A failed removal leaves the import incomplete and cannot advance the baseline. The next full fetch retries the work.

Addresses are recorded and applied in batches of 500, so a large feed does not hold up CrowdSec decisions while it imports. Addresses the controller rejects stay recorded as pending and are retried by the next reconcile.

Each feed, including the AbuseIPDB feed, has four Prometheus metrics labelled with its claim source (`source="blocklist:sha256:..."`, which the `blocklist: feed configured` startup log line pairs with the feed's host): `crowdsec_unifi_feed_entries` (entries the last applied fetch listed), `crowdsec_unifi_feed_last_success_timestamp_seconds` (last fetch applied in full), `crowdsec_unifi_feed_fetch_errors_total` (failed fetches) and `crowdsec_unifi_feed_consecutive_failures` (including partial imports). Alert when the last success is older than a few refresh intervals, for example `time() - crowdsec_unifi_feed_last_success_timestamp_seconds > 3 * 86400` with the default 24h interval.

A feed may redirect up to three times. A redirect from `https://` to `http://` is refused, and so is a redirect to a different host on a private, loopback, link-local or other internal address: literal addresses are refused before the request, and host names when they resolve to one at connect time. A feed URL configured with an internal address directly is fetched as configured. With `HTTPS_PROXY` or `HTTP_PROXY` set, the proxy connects to the redirect target, so the bouncer resolves the target name itself first and refuses the redirect when the name resolves to an internal address or does not resolve at all. The proxy can still resolve the name differently; limit where the proxy itself may connect if that matters in your network.

---

## AbuseIPDB Blocklist

The bouncer can import one of the aggregated AbuseIPDB lists published by [borestad/blocklist-abuseipdb](https://github.com/borestad/blocklist-abuseipdb) (~100% confidence, updated several times a day), and filter it by country. Every line in those lists carries the reporting country in its comment (`1.12.48.131  # CN  AS45090 ...`), which is what the filter reads.

| Variable | Default | Description |
|----------|---------|-------------|
| `ABUSEIPDB_LIST` | none | Which list to import, by days of reports: `1d`, `3d`, `7d`, `14d`, `30d`, `60d`, `90d`, `120d`, `180d` or `365d`. Empty disables the feed. |
| `ABUSEIPDB_URL` | derived from `ABUSEIPDB_LIST` | Optional absolute HTTP(S) URL for a trusted mirror or local test feed. Requires `ABUSEIPDB_LIST`. The URL contributes to an opaque feed claim key. |
| `ABUSEIPDB_COUNTRY_INCLUDE` | none | Comma-separated ISO 3166 two-letter country codes. When set, only entries from these countries are banned; entries without a country tag are dropped. |
| `ABUSEIPDB_COUNTRY_EXCLUDE` | none | Comma-separated country codes never banned from this list. Applied after the include list. A code may not appear in both. |
| `ABUSEIPDB_REFRESH_INTERVAL` | `6h` | How often to re-fetch the list. Bans expire at `now + 2×ABUSEIPDB_REFRESH_INTERVAL` unless refreshed. |

```bash
# Last 7 days of reports, only from these countries, refreshed every 6 hours
ABUSEIPDB_LIST=7d
ABUSEIPDB_COUNTRY_INCLUDE=CN,RU,KP,IR
```

```bash
# Last 24 hours of reports, everything except your own country
ABUSEIPDB_LIST=1d
ABUSEIPDB_COUNTRY_EXCLUDE=US
```

**How filtering saves space.** Upstream only publishes whole-world files, so the full list is downloaded each time. The body is filtered line by line as it arrives: entries outside the filter are never held in memory, written to the ban database, or sent to UniFi. Every 10,000 addresses is one firewall group shard, so a tight filter directly cuts the number of shards and API writes.

**Changing the filter.** After each successful fetch, bans this feed placed on addresses it no longer lists (because upstream dropped them, or because you narrowed the filter) are released straight away, so the first fetch after a restart shrinks UniFi to match. An address CrowdSec or another feed also blocks stays banned. A filter that matches none of the entries is treated as a failed fetch, because a mistyped code or a change in the feed's format looks the same: it logs `blocklist: fetch failed` with `country filter matched none of the ... entries; previous bans kept`, and the feed's bans stay until the outage outlasts `BAN_TTL`.

If a response contains an invalid entry, valid matching entries are still imported, but no existing feed claims are pruned that round. The response does not reset the `BAN_TTL` outage timer; if incomplete responses continue, claims absent from the valid entries eventually expire. The startup log pairs each opaque claim source key with the feed's scheme and host for database troubleshooting, without logging URL paths or queries.

**Size limits.** A feed may hold at most 250,000 addresses, counted after filtering, and the download is capped at 64 MiB. As of this writing the `1d` list is about 51,000 addresses and `90d` about 13 MB; `120d` and longer exceed the address limit unfiltered, so they are only accepted with `ABUSEIPDB_COUNTRY_INCLUDE`. If a filtered result still exceeds the limit, the fetch fails and the previous bans are kept, as for any failing feed.

The feed shares the ban database, whitelist (`BLOCK_WHITELIST`) and outage handling of [External Blocklists](#external-blocklists). Its opaque `abuseipdb:sha256:...` claim key is distinct from a generic blocklist claim even when both use the same URL. Fetch logs include `filtered` and `removed` counts.

---

## AbuseIPDB Reporting

The bouncer can report the bans of your own CrowdSec installation to [AbuseIPDB](https://www.abuseipdb.com). It is off by default. Reports are public and carry your account's name, so read [what is reported](#what-is-reported) before you turn it on. It has nothing to do with [`ABUSEIPDB_LIST`](#abuseipdb-blocklist), which imports addresses; either works without the other.

| Variable | Default | Description |
|----------|---------|-------------|
| `ABUSEIPDB_REPORT_ENABLED` | `false` | Report bans to AbuseIPDB. |
| `ABUSEIPDB_API_KEY` | — | AbuseIPDB API v2 key. Required for reporting, except with `DRY_RUN=true`. `_FILE` variant supported. |
| `ABUSEIPDB_REPORT_DAILY_LIMIT` | `1000` | Most reports sent per day (00:00 to 24:00 UTC). A free account may send 1,000; set your plan's limit, or less if other programs use the same key. |
| `ABUSEIPDB_REPORT_MIN_DURATION` | `0` | Report only decisions at least this long, for example `1h`. |
| `ABUSEIPDB_REPORT_MANUAL` | `false` | Also report bans added with `cscli decisions add`. |
| `ABUSEIPDB_REPORT_WHITELIST` | — | Comma-separated IPs and CIDRs that are never reported, in addition to `BLOCK_WHITELIST`. |
| `ABUSEIPDB_REPORT_SCENARIO_EXCLUDE` | — | Comma-separated substrings of scenarios that are never reported, in any case, in addition to `BLOCK_SCENARIO_EXCLUDE`. |

```bash
ABUSEIPDB_REPORT_ENABLED=true
ABUSEIPDB_API_KEY_FILE=/run/secrets/abuseipdb_api_key
# Your own public addresses are never reported if they are listed here
BLOCK_WHITELIST=203.0.113.10
```

`diagnose` checks the key. With `DRY_RUN=true` the bouncer logs `dry run: would report to AbuseIPDB` with the categories and the comment instead of sending anything, which shows what your scenarios would publish.

### What is reported

A report holds the address, one or more AbuseIPDB categories derived from the scenario name, the comment `CrowdSec detection | scenario: ssh-bf`, and the time the bouncer received the ban if that is more than a minute ago. No log lines, host names or addresses of yours are sent. With `ABUSEIPDB_REPORT_MANUAL=true`, a reason given with `cscli decisions add --reason` appears in the comment; the one `cscli` generates names your machine and is replaced by `manual decision`.

These are never reported:

- decisions from the community blocklist, from lists or from the console, and bans made with this bouncer's `ban` command or a [blocklist feed](#external-blocklists): they are not detections of yours
- ranges, and remediations other than `ban`
- private, reserved and transition addresses, `BLOCK_WHITELIST`, `ABUSEIPDB_REPORT_WHITELIST` and Cloudflare's proxy ranges
- scenarios about traffic whose source address can be forged, which [AbuseIPDB's reporting policy](https://www.abuseipdb.com/reporting-policy) excludes: `scan-multi_ports`, `udp-flood` and `syn-flood`. Exclude your own scenarios that read firewall logs or UDP services with `ABUSEIPDB_REPORT_SCENARIO_EXCLUDE`
- impossible-travel scenarios, which are about a user's sign-ins

`CROWDSEC_ORIGINS`, `BLOCK_MIN_DURATION` and `BLOCK_DECISION_TYPES` affect blocking only.

### When reports are sent

The bans that exist when reporting is turned on are not reported, and neither are bans the settings excluded when they were made, if you relax those settings later. Later bans are reported, including those CrowdSec made while the bouncer was stopped, if they are still active when it starts. After more than 24 hours without the bouncer or with reporting off, the bans made meanwhile are not reported, because CrowdSec does not say when it made them.

Reports wait in a queue in `DATA_DIR/abuseipdb.db` and are sent one at a time. An address is reported at most once in 24 hours. A report that has waited 24 hours is dropped, and so is one whose decision is deleted in CrowdSec before it was sent. Sending pauses until 00:00 UTC when the daily limit is used up, for as long as AbuseIPDB asks when it answers with a rate limit, for an hour when it rejects the key, and for up to 30 minutes at a time while it cannot be reached. Blocking never waits for reporting, and an unusable `abuseipdb.db` turns only reporting off.

Deleting `abuseipdb.db` while the bouncer is stopped resets the quota count and the cooldowns, and the next start again begins with the bans it does not know.

### Checking and withdrawing reports

```bash
docker exec cs-unifi-bouncer-pro /cs-unifi-bouncer-pro status reports
docker exec cs-unifi-bouncer-pro /cs-unifi-bouncer-pro unreport 203.0.113.42
```

`status reports` shows the queue, the quota, the last accepted report and the reason for a pause (`--json` for the raw answer). `unreport` withdraws a queued report and deletes every report your AbuseIPDB account made about the address, including those other programs sent with it. It does not lift the ban, and a decision made more than 24 hours after the last report about the address is reported again unless a whitelist covers it. Deleting a decision in CrowdSec does not delete a report that was already sent.

---

## Webhook Notifications

The bouncer can POST a JSON notification to a webhook URL when significant events occur.

| Variable | Default | Description |
|----------|---------|-------------|
| `WEBHOOK_URL` | — | URL to POST notifications to. Leave empty to disable. |
| `WEBHOOK_EVENTS` | — | Comma-separated list of event names to send. Empty sends all supported events when `WEBHOOK_URL` is set. Only the event names below are accepted; an unknown name stops startup. |

### Supported event names

| Event | Fired when | `detail` |
|-------|-----------|----------|
| `circuit_breaker_open` | The circuit breaker opens after consecutive controller failures (see `CIRCUIT_BREAKER_THRESHOLD`) | omitted |
| `circuit_breaker_close` | The circuit breaker resets to closed after a successful probe | omitted |
| `reconcile_drift` | A periodic reconcile adds and removes 100 or more IPs in total (`added + removed >= 100`). The startup reconcile does not fire it. | `{"added": N, "removed": N}` |
| `firewall_mode_changed` | The bouncer exits because a site loaded in legacy mode now needs zone mode (see [Firewall mode details](#firewall-mode-details)); its restart policy starts it again | `{"site": "...", "reason": "..."}` |
| `shard_create_failed` | A shard object could not be created on the controller, so the bans assigned to it are not enforced. Repeats at most once an hour per shard | `{"site", "family", "shard", "unsynced_ips", "consecutive_failures", "retry_in_seconds"}` |
| `ban_entry_refused` | The controller refused a ban entry, which is left out of its shard for an hour and then offered again. Repeats at most once an hour per entry and site | `{"site", "family", "shard", "entry", "retry_in_seconds"}` |
| `cloudflare_whitelist_sync_failed` | The initial, a periodic, or a SIGHUP-triggered Cloudflare whitelist sync failed. Repeats at most once an hour | `{"phase": "initial"}`, `{"phase": "refresh"}` or `{"phase": "reload"}` |
| `feed_refused` | A blocklist feed answered, but its content was refused: too large, over `BLOCKLIST_MAX_COVERAGE`, or without a usable entry. The previous bans stay for up to `BAN_TTL`. A feed that cannot be reached does not fire it. Repeats at most once an hour per feed | `{"host", "source", "reason"}` |
| `abuseipdb_reporting_paused` | Nothing is sent to AbuseIPDB because of `quota_exhausted`, `rate_limited`, `key_rejected` or `database_error`. An outage of AbuseIPDB does not fire it. Repeats at most once an hour per reason | `{"reason", "until"}`; no `until` for `database_error` |

The events that repeat at most once an hour add `"suppressed": N` to `detail` when N more of them were held back since the previous one, so a persistent failure does not flood the receiver. When such an event is dropped or `WEBHOOK_URL` does not accept it, the next one about the same subject is sent without waiting for the hour and counts the lost one in `suppressed`. The controller's error text is in the bouncer's log, not in the payload.

### Notification payload

```json
{
  "event": "reconcile_drift",
  "timestamp": "2026-03-07T12:00:00Z",
  "detail": {"added": 120, "removed": 3}
}
```

The payload always has `event` and `timestamp` (UTC, RFC 3339). `detail` is omitted for the circuit breaker events.

Notifications are delivered in the background, so a slow endpoint never delays syncing. Up to 64 events can be queued; further events are dropped with a `webhook: queue full, event dropped` warning. On shutdown, including the exit on a firewall mode change, queued events get up to 5 seconds to send. Webhook errors are logged at `warn` level and never cause the bouncer to exit or retry. The HTTP timeout for webhook POSTs is 5 seconds. Redirects are not followed, so the payload is only ever sent to `WEBHOOK_URL` itself, and an `http://` URL logs a startup warning because the payload then travels unencrypted. Logs show only the webhook host, because Slack- and Discord-style URLs carry a token in the path.

```bash
# Fire a notification when the circuit breaker trips or resets
WEBHOOK_URL=https://hooks.example.com/bouncer-alerts
WEBHOOK_EVENTS=circuit_breaker_open,circuit_breaker_close,reconcile_drift
```

---

## Operational

| Variable | Default | Description |
|----------|---------|-------------|
| `DRY_RUN` | `false` | Safe testing mode. The bouncer connects to both the UniFi controller and CrowdSec LAPI, reads existing state, and logs actions it *would* take. It does not change UniFi configuration or mutate bbolt state: the controller client refuses every request other than `GET` and `HEAD`, and the existing database is opened read-only. Username/password authentication still sends a login `POST` to create a session; API key authentication does not. The LAPI resync, the usage-metrics push, webhooks and the Cloudflare whitelist sync are skipped, and blocklist feeds are fetched but only logged. Turning off dry run after a dry run session starts cleanly with no phantom bbolt entries. |
| `LOG_LEVEL` | `info` | Log verbosity: `trace`, `debug`, `info`, `warn`, `error`, `fatal`, `panic`. Logs are written to stderr. Messages from the CrowdSec stream client carry `"component":"crowdsec-client"`; its per-poll debug messages appear only at `trace`. |
| `LOG_FORMAT` | `json` | Log format: `json` (structured, for Loki/Splunk) or `text` (human-readable) |
| `METRICS_ENABLED` | `true` | Enable the Prometheus metrics HTTP server |
| `METRICS_ADDR` | `:9090` | Address for the Prometheus metrics endpoint. Must not listen on the same port as `HEALTH_ADDR` while metrics are enabled: the same host and port, or the same port where either host is empty, `0.0.0.0` or `::` (every interface), fails validation. The default listens on every interface, which a container needs for published ports and scraping; when running on a host (for example under systemd) set `127.0.0.1:9090` unless a remote Prometheus must reach it. The shipped systemd unit does this. |
| `HEALTH_ADDR` | `:8081` | Address for health endpoints (`/healthz`, `/readyz`). The default listens on every interface; on a host set `127.0.0.1:8081`. The `healthcheck` subcommand reads this variable too. |
| `JANITOR_INTERVAL` | `1h` | How often the background janitor lifts expired ban claims, records `expire` history events, and updates the `crowdsec_unifi_db_size_bytes` metric |
| `SHUTDOWN_GRACE_PERIOD` | `30s` | Time given to in-flight goroutines to finish cleanly after a shutdown signal before the process exits forcefully. |
| `HEALTH_CHECK_LAPI` | `true` | When `true`, `/readyz` checks both the UniFi controller and CrowdSec LAPI. Set to `false` to check only the controller. Either way `/readyz` returns 503 `starting` until the first LAPI decision batch has been processed, so it stays unready while the LAPI is unreachable at startup. |

---

## Removed and Renamed Settings

| Variable | Effect |
|----------|--------|
| `FIREWALL_BATCH_WINDOW` | Renamed to `SYNC_INTERVAL`. When `SYNC_INTERVAL` is not set, its value is used, with a deprecation warning at startup; a value that is not a duration fails validation. |
| `FIREWALL_FLUSH_CONCURRENCY` | No effect: shards are written one at a time. Setting it logs a warning at startup. |
| `BLOCKLIST_NAME_PREFIX` | Ignored. |
| `ZONE_PAIRS_SCENARIO_MAP` | Startup error. Per-scenario policies were never provisioned; use `ZONE_PAIRS`. |
| `CLOUDFLARE_ZWHITELIST_ENABLED` | Startup error naming `CLOUDFLARE_WHITELIST_ENABLED`, the correct spelling. |
