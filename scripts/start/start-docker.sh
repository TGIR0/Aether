#!/usr/bin/env bash
set -euo pipefail

# Docker launcher for Aether Nightly.
# Persists WARP identity in a named volume ('aether-data') and binds ports to 127.0.0.1 only.
IMAGE="${AETHER_IMAGE:-aether:nightly}"
CONTAINER="${AETHER_CONTAINER:-aether-nightly}"
SOCKS_PORT="${AETHER_SOCKS_PORT:-1819}"
HTTP_PORT="${AETHER_HTTP_PORT:-1820}"

if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] docker is not installed or not in PATH." >&2
  exit 1
fi

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "[*] Local image '$IMAGE' not found; building from Dockerfile..."
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
  docker build -t "$IMAGE" "$REPO_ROOT"
fi

echo "==========================================================================="
echo " Aether Nightly (Docker) | EXPERIMENTAL BUILD - MAY HAVE BUGS"
echo " Image:  ${IMAGE}  |  Volume: aether-data:/data"
echo " SOCKS5: 127.0.0.1:${SOCKS_PORT}  |  HTTP Proxy: 127.0.0.1:${HTTP_PORT}"
echo "==========================================================================="
echo

exec docker run --rm -it \
  --name "$CONTAINER" \
  -p "127.0.0.1:${SOCKS_PORT}:1819" \
  -p "127.0.0.1:${HTTP_PORT}:1820" \
  -v aether-data:/data \
  -e AETHER_AUTO="${AETHER_AUTO:-1}" \
  -e AETHER_IP="${AETHER_IP:-v4}" \
  -e AETHER_H2_POOL="${AETHER_H2_POOL:-4}" \
  -e AETHER_QUIC_CC="${AETHER_QUIC_CC:-bbr2}" \
  -e AETHER_QUIC_KEEPALIVE_SECS="${AETHER_QUIC_KEEPALIVE_SECS:-15}" \
  -e AETHER_MASQUE_MTU="${AETHER_MASQUE_MTU:-1350}" \
  -e AETHER_MASQUE_SNI="${AETHER_MASQUE_SNI:-www.cloudflare.com}" \
  -e AETHER_OPENER="${AETHER_OPENER:-auto}" \
  -e AETHER_NOIZE="${AETHER_NOIZE:-off}" \
  -e AETHER_TLS_PROFILE="${AETHER_TLS_PROFILE:-chrome}" \
  -e AETHER_DISABLE_SESSION_TICKET="${AETHER_DISABLE_SESSION_TICKET:-1}" \
  -e AETHER_HEALTH_PROBE_SECS="${AETHER_HEALTH_PROBE_SECS:-20}" \
  -e AETHER_HEALTH_PROBE_FAILS="${AETHER_HEALTH_PROBE_FAILS:-2}" \
  -e AETHER_PERF_PROFILE="${AETHER_PERF_PROFILE:-auto}" \
  -e AETHER_SOCKS="0.0.0.0:1819" \
  -e AETHER_HTTP_PROXY="0.0.0.0:1820" \
  -e AETHER_STATS="${AETHER_STATS:-1}" \
  -e AETHER_LOG_REDACT="${AETHER_LOG_REDACT:-safe}" \
  "$IMAGE" --data-dir /data "$@"
