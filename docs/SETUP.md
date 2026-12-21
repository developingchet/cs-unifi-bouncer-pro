# Setup Guide

Step-by-step instructions for deploying cs-unifi-bouncer-pro with Docker.

Choose your path below: **quick deploy without cloning** (recommended for most users) or **clone the repository** (recommended for contributors and power users).

---

## Option A: Quick Deploy (No Git Clone)

Pull the compose file, seccomp profile, and you're running in under 2 minutes.

### Prerequisites

| Requirement | Details |
|-------------|---------|
| Docker Engine | 20.10 or later |
| Docker Compose | v2 or later (`docker compose` not `docker-compose`) |
| CrowdSec | 1.4.0 or later, running and accessible |
| UniFi controller | UniFi Network 7.x or later; Network 11 and later need an API key (zone-based firewall only) |
| UniFi credentials | API key (recommended) or local admin username/password |

Verify CrowdSec is running:

```bash
docker exec crowdsec cscli version
```

### Step 1: Register the Bouncer with CrowdSec

Generate a LAPI key for the bouncer:

```bash
docker exec crowdsec cscli bouncers add unifi-bouncer
```

**Copy the key output — it is only shown once.** If you lose it, delete the bouncer and add it again:

```bash
docker exec crowdsec cscli bouncers delete unifi-bouncer
docker exec crowdsec cscli bouncers add unifi-bouncer
```

### Step 2: Download the Required Files

```bash
curl -O https://raw.githubusercontent.com/developingchet/cs-unifi-bouncer-pro/main/docker-compose.standalone.yml
curl -O https://raw.githubusercontent.com/developingchet/cs-unifi-bouncer-pro/main/security/seccomp-unifi.json
```

### Step 3: Create Your `.env`

```bash
cat > .env <<'EOF'
UNIFI_URL=https://192.168.1.1
UNIFI_API_KEY=your-api-key-here
CROWDSEC_LAPI_KEY=paste-key-from-step-1-here
EOF
chmod 600 .env
```

**Get your UniFi API key** from: **Settings → Control Plane → Integrations**

For all available configuration options, see [CONFIGURATION.md](CONFIGURATION.md).

### Step 4: Check Network Connectivity

The bouncer needs to reach both your CrowdSec LAPI and your UniFi controller from inside its container:

- `CROWDSEC_LAPI_URL` defaults to `https://crowdsec:8080`.
- `UNIFI_URL` must be reachable from the container, typically `https://192.168.1.1`.

The standalone compose file passes only the variables listed under `environment:` to the container. To use another LAPI URL, set `CROWDSEC_LAPI_URL` in `.env` and uncomment its line in `docker-compose.standalone.yml`; an `http://` URL also needs the `CROWDSEC_LAPI_ALLOW_HTTP=true` line. Add other settings from [CONFIGURATION.md](CONFIGURATION.md) to that list the same way.

If CrowdSec is in a separate container, you may need to connect them to the same Docker network, or use an IP address instead of a hostname.

### Step 5: Start

```bash
docker compose -f docker-compose.standalone.yml up -d
docker logs -f cs-unifi-bouncer-pro
```

### Step 6: Verify

```bash
# CrowdSec should show the bouncer connected
docker exec crowdsec cscli bouncers list

# Health check
curl -s http://localhost:8081/healthz

# Test with a manual decision, then look it up in the bouncer's database
docker exec crowdsec cscli decisions add -i 203.0.113.42 -t ban -d 1h -r "setup test"
docker exec cs-unifi-bouncer-pro /cs-unifi-bouncer-pro status ip 203.0.113.42
# Clean up
docker exec crowdsec cscli decisions delete --ip 203.0.113.42
```

---

## Option B: Clone the Repository

For contributors, `.env.example` access, or local builds.

### Prerequisites

| Requirement | Details |
|-------------|---------|
| Docker Engine | 20.10 or later |
| Docker Compose | v2 or later (`docker compose` not `docker-compose`) |
| CrowdSec | 1.4.0 or later, running and accessible |
| UniFi controller | UniFi Network 7.x or later; Network 11 and later need an API key (zone-based firewall only) |
| UniFi credentials | API key (recommended) or local admin username/password |
| Git | Latest stable version |

Verify CrowdSec is running:

```bash
docker exec crowdsec cscli version
```

### Step 1: Register the Bouncer with CrowdSec

Generate a LAPI key for the bouncer:

```bash
docker exec crowdsec cscli bouncers add unifi-bouncer
```

**Copy the key output — it is only shown once.** If you lose it, delete the bouncer and add it again:

```bash
docker exec crowdsec cscli bouncers delete unifi-bouncer
docker exec crowdsec cscli bouncers add unifi-bouncer
```

### Step 2: Clone the Repository

```bash
git clone https://github.com/developingchet/cs-unifi-bouncer-pro.git
cd cs-unifi-bouncer-pro
```

### Step 3: Configure Environment Variables

```bash
cp .env.example .env
```

Edit `.env` and fill in the required values:

```bash
# Required — UniFi controller
UNIFI_URL=https://192.168.1.1          # Your controller IP or hostname
UNIFI_API_KEY=your-api-key-here        # Preferred over username/password

# Required — CrowdSec LAPI
CROWDSEC_LAPI_URL=http://crowdsec:8080
CROWDSEC_LAPI_ALLOW_HTTP=true
CROWDSEC_LAPI_KEY=<key from step 1>

# Firewall mode — leave as auto unless you need to force a specific mode
FIREWALL_MODE=auto

# Sites to protect — comma-separated UniFi site names
UNIFI_SITES=default
```

Secure the file so other users cannot read your credentials:

```bash
chmod 600 .env
```

For the full list of configuration options, see [CONFIGURATION.md](CONFIGURATION.md).

To import an AbuseIPDB list, optionally add the following to `.env` before
starting the container:

```dotenv
ABUSEIPDB_LIST=7d
ABUSEIPDB_COUNTRY_INCLUDE=CN,RU
```

The list is fetched on startup and every six hours by default. Country filters
use the two-letter country tag in each feed entry. See
[AbuseIPDB Blocklist](CONFIGURATION.md#abuseipdb-blocklist) for the other list
windows, exclusion filter, refresh interval, and trusted mirror URL option.

#### Using API key authentication (recommended)

An API key needs no login session and is the only way to manage zone-based firewall policies:

1. In the UniFi console, go to **Settings → Control Plane → Integrations**
2. Create an API key
3. Set `UNIFI_API_KEY` in `.env`

#### Using username/password authentication

For older controllers or where API keys are unavailable:

```bash
UNIFI_USERNAME=admin
UNIFI_PASSWORD=yourpassword
# Leave UNIFI_API_KEY unset or commented out
```

Username/password works with legacy firewall rules only. If the site uses the zone-based firewall, startup stops and asks for `UNIFI_API_KEY`; set one, or on UniFi Network 10.x and earlier set `FIREWALL_MODE=legacy`. UniFi Network 11 and later run every site on the zone-based firewall, so they need an API key.

#### Self-hosted UniFi Network Application

The bouncer also works with a self-hosted controller (for example the `linuxserver/unifi-network-application` Docker image). Point `UNIFI_URL` at its HTTPS port, usually `https://<host>:8443`. The bouncer detects the controller type on startup and logs `"layout":"standalone"`. Self-hosted controllers use a self-signed certificate by default, so set `UNIFI_CA_CERT` to its certificate, or `UNIFI_VERIFY_TLS=false` on a trusted network.

The standalone Network Application ends at 10.6. UniFi Network 11 is self-hosted on UniFi OS Server, which the bouncer handles like a console (`"layout":"unifi-os"`, API keys under **Settings → Control Plane → Integrations**). See [Upgrading the controller to UniFi Network 11](UPGRADING.md#upgrading-the-controller-to-unifi-network-11) before moving a legacy-mode site.

### Step 4: Ensure Network Connectivity

The bouncer must reach **both** your CrowdSec LAPI and your UniFi controller from inside the container.

**For `CROWDSEC_LAPI_URL`**, common values are:
- `http://crowdsec:8080` — if CrowdSec and the bouncer share a user-defined Docker network. Services of one Compose file do; for separate Compose projects, attach both to the same external network. Container names do not resolve on Docker's default bridge
- `http://192.168.1.100:8080` — if CrowdSec is on the Docker host, use the host IP
- `http://host.docker.internal:8080` — Docker Desktop trick to reach the host from inside a container

**For `UNIFI_URL`**, similarly ensure it's reachable — typically `https://192.168.1.1` or a hostname like `https://unifi.local`.

If CrowdSec and the bouncer are services of the same Compose file, no additional network configuration is needed. If they are on different networks or different hosts, adjust the URLs accordingly.

### Step 5: Pull the Docker Image

```bash
docker compose pull
```

This pulls the pre-built image from Docker Hub. The image is about an 8 MB download (about 31 MB unpacked), runs as
a non-root user in a distroless container, and is Cosign-signed on every release.

> **Building from source** is only needed for development or if you have forked
> the repository. Add `build: .` to the service in `docker-compose.yml` and run
> `docker compose build` instead.

### Step 6: Start the Container

```bash
docker compose up -d
```

The bouncer will:

1. Load and validate configuration
2. Open the bbolt database at `/data/bouncer.db`
3. Connect to the UniFi controller and authenticate
4. Connect to the CrowdSec LAPI stream and apply the current decisions
5. Run a startup reconcile once that first batch is applied (if `FIREWALL_RECONCILE_ON_START=true`)

### Step 7: Verify Deployment

#### Check container health

```bash
docker ps --filter name=cs-unifi-bouncer-pro
# Status should show "healthy" within the first check interval (30 s);
# failed checks during the 120 s start_period are not counted
```

#### Check startup logs

```bash
docker logs cs-unifi-bouncer-pro
```

Look for these startup log lines (exact field order may vary):

```json
{"level":"info","version":"v2.5.0","msg":"cs-unifi-bouncer-pro starting"}
{"level":"info","addr":"[::]:8081","msg":"health server started"}
{"level":"info","sites":["default"],"msg":"loading firewall infrastructure"}
{"level":"info","addr":":9090","msg":"Prometheus metrics server started"}
{"level":"info","msg":"firewall policies and rules repaired"}
```

The repair of existing policies or rules runs in the background after the
health server starts; on a large ban list it can take a few minutes, and new
decisions are applied meanwhile. A ban that lands in an existing shard is
enforced as soon as the shard is written; a shard created during the repair
gets its policy or rule once the repair finishes. A shard whose policy or rule cannot be
provisioned is logged as a warning and retried by the next sync; any other
repair failure, such as the controller refusing to list policies, stops the
bouncer so the container restarts.

If errors appear, check [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

#### Confirm LAPI connectivity

```bash
docker exec crowdsec cscli bouncers list
```

The `last_pull` column for `unifi-bouncer` should show a recent timestamp. It updates every poll interval (default 30 s).

#### Check health endpoints

```bash
curl -s http://localhost:8081/healthz    # Liveness — should return 200 OK
curl -s http://localhost:8081/readyz    # Readiness — 200 OK once the first LAPI batch is processed ("starting" until then)
```

#### Check Prometheus metrics

```bash
curl -s http://localhost:9090/metrics | grep crowdsec_unifi
```

### Step 8: Test with a Manual Decision

Inject a public test IP and confirm the bouncer processes it:

```bash
# Add a test ban
docker exec crowdsec cscli decisions add -i 203.0.113.42 -t ban -d 1h -r "setup test"

# Look the address up in the bouncer's database
docker exec cs-unifi-bouncer-pro /cs-unifi-bouncer-pro status ip 203.0.113.42
```

Individual bans are not logged at the default `info` level. Once the decision batch has been processed, the shard holding the address is written, logged as `shard flushed to UniFi`; a write that fails is retried every `SYNC_INTERVAL` (default 30 s). At `LOG_LEVEL=debug` each decision also logs `job applied` with `"action":"ban"` and the address.

Verify the IP appears in a `crowdsec-block-v4-*` group (legacy mode) or traffic matching list (zone mode), then clean up:

```bash
docker exec crowdsec cscli decisions delete --ip 203.0.113.42
```

---

## Network Scenarios

### Same-host Docker Compose (standard)

Both CrowdSec and the bouncer run on the same host using a shared Docker network. The `CROWDSEC_LAPI_URL` uses the service name as hostname:

```bash
CROWDSEC_LAPI_URL=http://crowdsec:8080
CROWDSEC_LAPI_ALLOW_HTTP=true
```

### TLS-enabled LAPI

If CrowdSec is configured with TLS:

```bash
CROWDSEC_LAPI_URL=https://crowdsec:8080
CROWDSEC_LAPI_VERIFY_TLS=true
CROWDSEC_LAPI_CA_CERT=/etc/ssl/certs/crowdsec-ca.pem # when using a private CA
```

### Self-signed certificates (UniFi)

If your UniFi controller uses a self-signed certificate:

```bash
# Option 1: Provide the CA certificate
UNIFI_CA_CERT=/etc/ssl/certs/my-unifi-ca.pem
# Mount the cert in docker-compose.yml: - /path/to/ca.pem:/etc/ssl/certs/my-unifi-ca.pem:ro

# Option 2: Disable TLS verification (NOT recommended for production)
UNIFI_VERIFY_TLS=false
```

### Remote CrowdSec instance

```bash
CROWDSEC_LAPI_URL=https://192.168.1.10:8080
CROWDSEC_LAPI_CA_CERT=/etc/ssl/certs/crowdsec-ca.pem
```

### Multiple UniFi sites

```bash
UNIFI_SITES=default,homelab,iot
```

Bans are applied to all listed sites simultaneously.

---

## Updating

The compose files run `latest` unless `BOUNCER_IMAGE` in `.env` names another
image. Read the release notes first, then:

```bash
# Check the signature of the release you are about to run (needs cosign)
cosign verify developingchet/cs-unifi-bouncer-pro:latest \
  --certificate-identity-regexp="https://github.com/developingchet/cs-unifi-bouncer-pro/.github/workflows/release.yml@refs/tags/.*" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com"

# Pull it and recreate the container
docker compose pull
docker compose up -d --force-recreate cs-unifi-bouncer-pro

# Check logs after restart
docker logs cs-unifi-bouncer-pro
```

To stay on a release until you choose to move, set
`BOUNCER_IMAGE=developingchet/cs-unifi-bouncer-pro:2.5.0` in `.env`, or pin the
`@sha256:` digest that `cosign verify` printed; that digest runs exactly the
image that was checked, even if a tag were later moved.

The startup reconcile (`FIREWALL_RECONCILE_ON_START=true`) automatically syncs the UniFi firewall state with the bbolt database after an update.

---

## Uninstalling

```bash
# Stop and remove the container
docker compose down

# Remove the data volume (this deletes all persistent state)
docker volume rm cs-unifi-bouncer-pro_bouncer-data

# Remove the bouncer registration from CrowdSec
docker exec crowdsec cscli bouncers delete unifi-bouncer
```

To clean up UniFi firewall objects before removal, stop the daemon with `docker compose stop cs-unifi-bouncer-pro`, run `docker compose run --rm --no-deps cs-unifi-bouncer-pro drain --force`, then remove the container and volume.
