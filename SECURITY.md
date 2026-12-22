# Security Policy

## Supported Versions

Only the latest release receives security fixes. Older versions are unsupported.

| Version | Supported |
|---------|-----------|
| latest  | ✓         |
| < latest | ✗        |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report security issues privately via [GitHub Security Advisories](https://github.com/developingchet/cs-unifi-bouncer-pro/security/advisories/new).

### Response Timeline

| Stage | Target |
|-------|--------|
| Acknowledgement | 3 business days |
| Status update | 7 business days |
| Remediation target | 30 days from confirmed reproduction |
| Critical (CVSS ≥ 9.0) | Expedited — best effort |

We follow coordinated vulnerability disclosure. We will credit reporters in the release notes unless anonymity is requested. GitHub keeps a private report confidential until the advisory is published.

Reproduce a problem only against a CrowdSec instance, a UniFi controller and a host you own or are authorized to test. Do not change a production firewall policy, submit real addresses to a third-party abuse service, or include an unfixed vulnerability in someone else's project in a report. Reports made in good faith within this scope will not be treated as a violation of this policy.

## Security Features

### Runtime Isolation

The Docker image is hardened by default:

- **Distroless base** (`gcr.io/distroless/static-debian12`) — no shell, no package manager, no OS utilities
- **Non-root user** — runs as UID 65532 (`nonroot`)
- **Dropped capabilities** — `cap_drop: ALL` in `docker-compose.yml`
- **Read-only filesystem** — `read_only: true` in `docker-compose.yml`; only `/tmp` (a 10 MB `noexec,nosuid` tmpfs) and the data volume are writable
- **Seccomp profile** — `security/seccomp-unifi.json` restricts the bouncer to the exact syscalls required; all others return `EPERM`
- **No new privileges** — `no-new-privileges:true` prevents privilege escalation via setuid binaries

### Secret Protection

- All credentials (passwords, API keys, LAPI key) are loaded exclusively from environment variables or `_FILE` variants (Docker/Kubernetes secrets)
- A `RedactWriter` wraps every log output path and replaces sensitive values with `[REDACTED]` before they are written — API keys, passwords, and Bearer tokens (including base64-encoded tokens) are redacted if accidentally referenced
- Feed logs show only URL scheme and host. Ban claims use stable, importer-specific opaque keys instead of storing feed URL paths or query strings; older URL-based claims are migrated on startup
- Credentials are never written to disk

### Network Security

- UniFi controller connections use HTTPS by default. Plaintext HTTP requires `UNIFI_REQUIRE_HTTPS=false`; TLS 1.2 minimum applies to HTTPS connections.
- Self-signed certificate support via `UNIFI_CA_CERT` (avoid disabling verification in production)
- HTTP timeouts configured via `UNIFI_HTTP_TIMEOUT` (default 120 s) and `SESSION_REAUTH_TIMEOUT`

#### CrowdSec LAPI transport security

`CROWDSEC_LAPI_URL` accepts both `http://` and `https://` schemes.

- **`https://` is the default**. With `https://`, the LAPI key is protected in transit and TLS 1.2 minimum is enforced. Set `CROWDSEC_LAPI_CA_CERT` for a private CA.
- **`http://` is only safe** when the connection is confined to a loopback address (`127.0.0.1`, `::1`) or a Unix socket — i.e. the LAPI process is on the same host and the connection never crosses a network interface. On a shared container bridge network, `http://` sends the LAPI key in plaintext and exposes it to any process that can observe the network traffic.
- A non-loopback `http://` URL requires `CROWDSEC_LAPI_ALLOW_HTTP=true` and emits a startup warning.

`.env.example` keeps the default `https://` URL and shows, commented out, the two lines an `http://` LAPI on a same-host Docker network needs. Remote LAPI and multi-node deployments should use HTTPS with certificate verification.

## Seccomp Profile

The profile (`security/seccomp-unifi.json`) uses `SCMP_ACT_ERRNO` as the default
action — all syscalls are denied unless explicitly listed. `clone` is allowed
only without namespace flags, and `clone3` fails with `ENOSYS` so that the Go
runtime and runc fall back to `clone`, whose flags the filter can inspect.

The allowlist is grouped into four categories:

#### Go runtime initialization (required at startup, not called by application logic)

| Syscall | Reason |
|---|---|
| `execve` | runc requires this to exec the entrypoint binary into the container process |
| `arch_prctl` | Go runtime uses `ARCH_SET_FS` to configure the FS register for goroutine-local storage (TLS) |
| `prctl` | Go runtime sets thread names via `PR_SET_NAME` during scheduler initialization |
| `membarrier` | Go runtime calls this for memory ordering between OS threads during goroutine scheduler init |
| `rseq` | Restartable sequences — registered by the Go runtime since Go 1.21 |
| `set_tid_address` | Go runtime thread initialization |
| `prlimit64` | Go runtime stack size checks at startup |
| `eventfd2` | Go network poller creates its wakeup fd during `netpollinit()` |
| `clone` | OS thread creation for the goroutine scheduler; allowed only when no namespace flag is set |
| `set_robust_list` | Kernel robust futex list — registered per-thread by the Go runtime |
| `sigaltstack` | Alternate signal stack — set up per-thread by the Go runtime |
| `rt_sigaction` / `rt_sigprocmask` / `rt_sigreturn` | Signal handling for goroutine preemption and panic recovery |
| `capget` / `capset` | Required by runc at container init to check/set capabilities. Without it the container fails to start with "unable to get capability version" |

#### Network and I/O (core bouncer functionality)

| Syscall | Reason |
|---|---|
| `socket` / `bind` / `connect` / `listen` / `accept4` | TCP/HTTPS to UniFi controller and CrowdSec LAPI |
| `sendto` / `sendmsg` / `recvfrom` / `recvmsg` | Socket I/O |
| `setsockopt` / `getsockopt` / `getsockname` | Socket configuration |
| `getpeername` | Called after `connect()` completes to verify the remote endpoint address |
| `epoll_create1` / `epoll_ctl` / `epoll_pwait` / `epoll_pwait2` / `epoll_wait` | Go netpoller event loop; `epoll_pwait2` is the newer variant (kernel 5.11+) used by Go 1.21+ for scalable async I/O |
| `pselect6` | Go's netpoller fallback selector on systems without epoll support |
| `ppoll` | Netpoller fallback, used alongside `epoll_pwait` |
| `read` / `readv` / `write` / `writev` / `pread64` / `pwrite64` | File and socket reads/writes (vectored and positional variants) |
| `close` | Closing files and sockets |
| `openat` / `fstat` / `fstatfs` / `newfstatat` / `statx` / `stat` | File access (bbolt database, config) |
| `mkdirat` | Creating `DATA_DIR` when it does not exist |
| `flock` | bbolt acquires `LOCK_EX\|LOCK_NB` advisory lock on `bouncer.db` at open time |
| `fallocate` | bbolt pre-allocates disk space on database creation and growth |
| `fsync` / `fdatasync` / `ftruncate` | bbolt ACID write path; `fdatasync` flushes data faster than full `fsync` |
| `lseek` / `getdents64` / `readlinkat` | bbolt and `/etc/os-release` detection |
| `unlinkat` | bbolt compaction (temp file replacement) |
| `pipe2` | Internal Go runtime wakeup pipes |

#### Memory and scheduling

| Syscall | Reason |
|---|---|
| `mmap` / `mprotect` / `munmap` | Go heap allocator and bbolt mmap mode (database file memory mapping) |
| `madvise` | bbolt calls `madvise(MADV_RANDOM)` after mmap at database open to disable read-ahead |
| `msync` | bbolt flushes dirty mmap pages to disk on every commit using `msync(MS_SYNC)` for ACID guarantees |
| `brk` | Initial heap growth |
| `futex` | Goroutine mutex and channel synchronization |
| `futex_waitv` | Go 1.21+ goroutine scheduler optimization for kernel ≥ 5.16. Used for park/unpark during all I/O waits including TLS; without it every network request hangs until its timeout |
| `sched_getaffinity` / `sched_yield` | GOMAXPROCS detection and cooperative scheduling |
| `nanosleep` / `clock_gettime` / `clock_nanosleep` / `gettimeofday` | Timers (decision TTL, rate limiter, batch window); `clock_nanosleep` is used by Go runtime timer implementation |
| `timerfd_create` / `timerfd_settime` / `timerfd_gettime` | Go's timer implementation; `timerfd` is the kernel interface backing Go's efficient timer heap |
| `getrandom` | Go `crypto/rand` entropy source; required for TLS client handshakes in both UniFi HTTPS and CrowdSec LAPI connections |
| `tgkill` | Go runtime sends signals to specific threads for preemption |
| `exit` / `exit_group` / `restart_syscall` | Process and goroutine teardown |
| `wait4` | Used by Go test runner; inert in production |
| `getpid` / `gettid` | Runtime diagnostics and logging |
| `uname` | OS version detection for LAPI usage-metrics payload |
| `dup` / `dup2` / `dup3` | File descriptor management |
| `fcntl` | File descriptor flags (bbolt, net) |
| `fchmod` | bbolt database file permission hardening |

#### 32-bit ARM variants

On `linux/arm/v7` the kernel has separate calls for 64-bit offsets and times. The
profile allows those in the table, so that the published armv7 image can run under
it too. `scripts/validate-seccomp.sh` fails when one of them is missing while the
call it stands in for is allowed. CI runs the profile itself on amd64 only.

| Syscall | Stands in for |
|---|---|
| `mmap2` | `mmap` |
| `open` | `openat`; the Go runtime uses it on 32-bit ARM to read files in `/proc` and `/sys` at startup |
| `fstat64` / `fstatat64` / `stat64` | `fstat` / `newfstatat` / `stat` |
| `fstatfs64` / `statfs64` | `fstatfs` |
| `ftruncate64` / `_llseek` / `fcntl64` | `ftruncate` / `lseek` / `fcntl` |
| `futex_time64` / `clock_gettime64` / `clock_nanosleep_time64` | `futex` / `clock_gettime` / `clock_nanosleep` |
| `ppoll_time64` / `pselect6_time64` | `ppoll` / `pselect6` |
| `timerfd_settime64` / `timerfd_gettime64` | `timerfd_settime` / `timerfd_gettime` |

#### Syscalls intentionally excluded

| Syscall | Why excluded |
|---|---|
| `ptrace` | Debugging/tracing |
| `process_vm_readv` / `process_vm_writev` | Cross-process memory access |
| `perf_event_open` | Performance profiling |
| `kexec_load` | Kernel replacement |
| `mount` / `umount2` | Filesystem mounting |
| `reboot` | System reboot |
| `setuid` / `setgid` / `setgroups` | Privilege escalation — process runs as non-root |
| `chroot` / `pivot_root` | Filesystem root changes |
| `init_module` / `finit_module` | Kernel module loading |

### Validating the profile

The CI `Validate Seccomp Profile` job checks the allowlist with
`scripts/validate-seccomp.sh`. The `Seccomp Integration Test` job then builds the
production image and runs:

```bash
docker run --rm \
  --security-opt "seccomp:./security/seccomp-unifi.json" \
  --security-opt no-new-privileges:true \
  --cap-drop ALL \
  cs-unifi-bouncer-test:ci \
  version
```

The `version` subcommand prints the version string and exits 0. It requires no
network, no UniFi controller, and no CrowdSec, and exercises the Go runtime
initialization path, the most syscall-dense phase. A second step runs
`reconcile` under the same options with an empty data volume and an unreachable
controller: it must create and open the database and then fail on the
connection (exit 1), not on a blocked syscall (`operation not permitted`, or
exit 159 for `SIGSYS`).

### Profile maintenance

If the profile needs updating after a Go version bump or new dependency:

1. Temporarily change `defaultAction` to `SCMP_ACT_LOG` in a local copy
2. Run the production workload for several minutes under normal load
3. Check `journalctl -k --grep=SECCOMP` or `/var/log/syslog` for `type=SECCOMP` audit entries
4. Add any newly required syscalls to the allowlist
5. Revert `defaultAction` to `SCMP_ACT_ERRNO`
6. Validate with the CI test

## Supply Chain Integrity

Every release tag triggers `.github/workflows/release.yml`, which:

1. Fails unless the tagged commit is on `main`, and builds without restoring the Go or Docker build caches, so nothing an earlier workflow run cached can reach a release
2. Builds one multi-arch image (`amd64`, `arm64`, `arm/v7`) and pushes it to Docker Hub and GHCR under the same digest
3. Scans the `amd64` image with **Trivy** before the push and every platform of the pushed digest before the version tags exist; a `HIGH` or `CRITICAL` CVE that has a fix stops the release
4. Signs the image with **Cosign** keyless OIDC (no long-lived signing key)
5. Generates a **CycloneDX SBOM**, attaches it to the image as an attestation and publishes it with the release
6. Records **SLSA build provenance** for the image and the binaries
7. Publishes the binaries with a `checksums.txt` that covers every binary and the SBOM, signed with **Cosign** keyless OIDC

Every pull request and push to `main`, plus a weekly scheduled run, also:

- Verifies module checksums against `go.sum` (`go mod verify`)
- Runs **govulncheck**, which fails on known vulnerabilities in code the bouncer calls
- Builds the image and scans it with **Trivy**
- Runs **CodeQL** static analysis (GitHub default setup); findings go to the Security tab
- Scans the Go modules and GitHub Actions with **[Socket](https://socket.dev)**; pull requests that add a dependency violating the Socket policy are blocked

A weekly workflow rescans the published `latest` image for every platform, so CVEs disclosed after a release show up in the Security tab. [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/developingchet/cs-unifi-bouncer-pro) grades the repository's own practices (pinned actions, token permissions, branch protection, signed releases).

To verify a release image:

```bash
# Verify Cosign signature
cosign verify developingchet/cs-unifi-bouncer-pro:2.7.0 \
  --certificate-identity-regexp="https://github.com/developingchet/cs-unifi-bouncer-pro/.github/workflows/release.yml@refs/tags/.*" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com"

# Verify the SBOM attestation and print the SBOM
cosign verify-attestation developingchet/cs-unifi-bouncer-pro:2.7.0 \
  --type cyclonedx \
  --certificate-identity-regexp="https://github.com/developingchet/cs-unifi-bouncer-pro/.github/workflows/release.yml@refs/tags/.*" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  | jq -r '.payload | @base64d | fromjson | .predicate'

# Verify the build provenance (GitHub CLI)
gh attestation verify oci://developingchet/cs-unifi-bouncer-pro:2.7.0 \
  --repo developingchet/cs-unifi-bouncer-pro
```

Releases also publish the same image, with its signature and attestations, to
`ghcr.io/developingchet/cs-unifi-bouncer-pro`; the commands above work with that
name in place of `developingchet/cs-unifi-bouncer-pro`.

To verify downloaded release binaries:

```bash
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp="https://github.com/developingchet/cs-unifi-bouncer-pro/.github/workflows/release.yml@refs/tags/.*" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com"
sha256sum --ignore-missing -c checksums.txt

# Build provenance of one binary (GitHub CLI)
gh attestation verify cs-unifi-bouncer-pro-linux-amd64 \
  --repo developingchet/cs-unifi-bouncer-pro
```

## Vulnerability Scope

### In Scope

- The Go bouncer binary (`cmd/bouncer/`)
- `Dockerfile` and container configuration
- GitHub Actions workflows (`.github/workflows/`)
- Published Docker images on Docker Hub

### Out of Scope

- CrowdSec LAPI (upstream — report to CrowdSec)
- UniFi controller firmware or API (report to Ubiquiti)
- Denial-of-service attacks requiring access to the metrics/health port (`:9090`, `:8081`)
- Theoretical exploits without a demonstrated attack path

## Dependency Updates

Dependabot keeps the Go modules, the CI tools in `.github/tools`, the Socket CLI, GitHub Actions and the Dockerfile base images up to date. Every action is pinned to a commit SHA, with its version in a comment beside it. Go modules are pinned by version in `go.mod` and by hash in `go.sum`. CVE patches in indirect dependencies are addressed on a best-effort basis as they appear in govulncheck and Trivy scans.

### Dependency alerts

`socket.yml` disables no Socket alert types. An alert that is expected for this project (for example network access in an HTTP client library) is triaged in the Socket dashboard and recorded here with the reason, rather than hidden in the configuration.
