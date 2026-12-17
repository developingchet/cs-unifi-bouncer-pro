#!/usr/bin/env bash
set -euo pipefail
image=${1:-cs-unifi-bouncer-pro:local}
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt "seccomp:./security/seccomp-unifi.json" \
  --security-opt no-new-privileges:true "$image" version
DATA_DIR=$(mktemp -d)
trap 'rm -f "$DATA_DIR/bouncer.db"; rmdir "$DATA_DIR"' EXIT
chmod 777 "$DATA_DIR"
set +e
OUTPUT=$(docker run --rm --network none --read-only \
  --security-opt "seccomp:./security/seccomp-unifi.json" \
  --security-opt no-new-privileges:true \
  --cap-drop ALL \
  -v "$DATA_DIR":/data \
  -e DRY_RUN=false \
  -e CROWDSEC_LAPI_KEY=test \
  -e UNIFI_URL=https://192.0.2.1 \
  -e UNIFI_API_KEY=test \
  -e UNIFI_HTTP_TIMEOUT=5s \
  "$image" reconcile 2>&1)
EXIT=$?
set -e
echo "$OUTPUT"
# reconcile will fail to connect (expected) but must not fail with EPERM
# A seccomp violation exits 159 (SIGSYS); connection failure exits 1.
if [ "$EXIT" -eq 159 ] || echo "$OUTPUT" | grep -Eiq 'operation not permitted|seccomp'; then
  echo "FAIL: seccomp blocked a required syscall (exit 159 = SIGSYS)"
  exit 1
fi
if [ "$EXIT" -ne 1 ]; then
  echo "FAIL: expected controller connection failure (exit 1), got $EXIT"
  exit 1
fi
if ! grep -Eiq 'network is unreachable|no route to host|connection refused' <<<"$OUTPUT"; then
  echo "FAIL: expected a network error from the isolated controller probe"
  exit 1
fi
test -s "$DATA_DIR/bouncer.db"
echo "OK: storage opened and controller connection failed as expected"
