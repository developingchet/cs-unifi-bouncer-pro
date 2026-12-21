#!/usr/bin/env bash
# validate-seccomp.sh — static validation for a seccomp profile JSON.
# Usage: bash scripts/validate-seccomp.sh [path-to-profile]
set -euo pipefail

PROFILE="${1:-security/seccomp-unifi.json}"

echo "Validating seccomp profile: $PROFILE"

# Check the file exists
if [ ! -f "$PROFILE" ]; then
  echo "ERROR: File not found: $PROFILE"
  exit 1
fi

command -v jq >/dev/null || { echo "ERROR: jq is required" >&2; exit 1; }

# Validate JSON syntax
if ! jq empty "$PROFILE" 2>/dev/null; then
  echo "ERROR: Invalid JSON in $PROFILE"
  exit 1
fi

# Check required top-level keys
for key in defaultAction syscalls; do
  if ! jq -e "has(\"$key\")" "$PROFILE" > /dev/null; then
    echo "ERROR: Missing required key: $key"
    exit 1
  fi
done

# Verify the default action is a deny (not an allow-all)
DEFAULT_ACTION=$(jq -r '.defaultAction' "$PROFILE")
if [ "$DEFAULT_ACTION" = "SCMP_ACT_ALLOW" ]; then
  echo "ERROR: defaultAction is SCMP_ACT_ALLOW — profile is not an allowlist."
  exit 1
fi

# Verify critical syscalls are present in the allowlist
REQUIRED_SYSCALLS=(
  "read" "write" "close" "fstat" "mmap" "munmap"
  "rt_sigaction" "rt_sigprocmask" "rt_sigreturn"
  "futex" "nanosleep" "clock_nanosleep"
  "socket" "connect" "sendto" "recvfrom"
  "openat" "getdents64" "execve" "exit_group"
)

ALLOWLIST=$(jq -r '.syscalls[] | select(.action == "SCMP_ACT_ALLOW") | .names[]' "$PROFILE" 2>/dev/null || true)

MISSING=()
for syscall in "${REQUIRED_SYSCALLS[@]}"; do
  if ! echo "$ALLOWLIST" | grep -qx "$syscall"; then
    MISSING+=("$syscall")
  fi
done

if [ ${#MISSING[@]} -gt 0 ]; then
  echo "WARNING: These commonly required syscalls are not in the allowlist:"
  for s in "${MISSING[@]}"; do
    echo "  - $s"
  done
  echo "(This may be intentional for a minimal profile — review before merging)"
fi

# On 32-bit ARM the image makes other calls in place of some of the 64-bit
# ones. A profile that lists the architecture and allows the call on the left
# has to allow the one on the right, or the linux/arm/v7 image fails where the
# others run.
ARM_VARIANTS=(
  "clock_gettime:clock_gettime64" "clock_nanosleep:clock_nanosleep_time64"
  "fcntl:fcntl64" "fstat:fstat64" "fstatfs:fstatfs64" "fstatfs:statfs64"
  "ftruncate:ftruncate64" "futex:futex_time64" "lseek:_llseek" "mmap:mmap2"
  "newfstatat:fstatat64" "openat:open" "ppoll:ppoll_time64"
  "pselect6:pselect6_time64" "stat:stat64"
  "timerfd_gettime:timerfd_gettime64" "timerfd_settime:timerfd_settime64"
)
if jq -e '(.architectures // []) | index("SCMP_ARCH_ARM")' "$PROFILE" > /dev/null; then
  MISSING_ARM=()
  for pair in "${ARM_VARIANTS[@]}"; do
    if grep -qx "${pair%%:*}" <<<"$ALLOWLIST" && ! grep -qx "${pair##*:}" <<<"$ALLOWLIST"; then
      MISSING_ARM+=("${pair##*:}")
    fi
  done
  if [ ${#MISSING_ARM[@]} -gt 0 ]; then
    echo "ERROR: SCMP_ARCH_ARM is listed, but these 32-bit syscalls are not in the allowlist:"
    printf '  - %s\n' "${MISSING_ARM[@]}"
    exit 1
  fi
fi

# Namespace-creating syscalls must not be allowed unconditionally. clone is
# allowed only with an argument filter that rejects the namespace flags, and
# clone3 (whose flags live in a struct seccomp cannot inspect) must be denied
# so the Go runtime falls back to clone.
UNFILTERED=$(jq -r '.syscalls[]
  | select(.action == "SCMP_ACT_ALLOW" and ((.args // []) | length) == 0)
  | .names[]
  | select(. == "clone" or . == "clone3" or . == "unshare" or . == "setns")' "$PROFILE")
if [ -n "$UNFILTERED" ]; then
  echo "ERROR: these syscalls are allowed without an argument filter:"
  echo "$UNFILTERED" | sed 's/^/  - /'
  exit 1
fi

COUNT=$(jq '[.syscalls[] | select(.action == "SCMP_ACT_ALLOW") | .names | length] | add // 0' "$PROFILE")
echo "OK: Profile valid — $COUNT syscall entries in allowlist (defaultAction: $DEFAULT_ACTION)"
