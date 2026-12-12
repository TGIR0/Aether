#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ -x "./aether" ]; then
  BIN="./aether"
elif command -v aether >/dev/null 2>&1; then
  BIN="$(command -v aether)"
else
  echo "[ERROR] 'aether' binary not found in $SCRIPT_DIR or PATH." >&2
  echo "Download aether-macos-$(uname -m).tar.gz from the nightly release and extract here." >&2
  exit 1
fi

# Clear macOS Gatekeeper quarantine flag on unsigned nightly binaries if present
if [ "$BIN" = "./aether" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine ./aether 2>/dev/null || true
  if [ -d "./pt" ]; then
    xattr -dr com.apple.quarantine ./pt 2>/dev/null || true
  fi
fi

unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

export AETHER_AUTO="${AETHER_AUTO:-1}"
export AETHER_IP="${AETHER_IP:-v4}"
export AETHER_H2_POOL="${AETHER_H2_POOL:-4}"
export AETHER_QUIC_CC="${AETHER_QUIC_CC:-bbr2}"
export AETHER_QUIC_KEEPALIVE_SECS="${AETHER_QUIC_KEEPALIVE_SECS:-15}"
export AETHER_MASQUE_MTU="${AETHER_MASQUE_MTU:-1350}"
export AETHER_MASQUE_SNI="${AETHER_MASQUE_SNI:-www.cloudflare.com}"
export AETHER_OPENER="${AETHER_OPENER:-auto}"
export AETHER_NOIZE="${AETHER_NOIZE:-off}"
export AETHER_TLS_PROFILE="${AETHER_TLS_PROFILE:-chrome}"
export AETHER_DISABLE_SESSION_TICKET="${AETHER_DISABLE_SESSION_TICKET:-1}"
export AETHER_HEALTH_PROBE_SECS="${AETHER_HEALTH_PROBE_SECS:-20}"
export AETHER_HEALTH_PROBE_FAILS="${AETHER_HEALTH_PROBE_FAILS:-2}"
export AETHER_PERF_PROFILE="${AETHER_PERF_PROFILE:-auto}"
export AETHER_DNS="${AETHER_DNS:-1.1.1.1,1.0.0.1}"
export AETHER_SOCKS="${AETHER_SOCKS:-127.0.0.1:1819}"
export AETHER_HTTP_PROXY="${AETHER_HTTP_PROXY:-127.0.0.1:1820}"
export AETHER_STATS="${AETHER_STATS:-1}"
export AETHER_STATS_SECS="${AETHER_STATS_SECS:-60}"
export AETHER_LOG_FILE="${AETHER_LOG_FILE:-logs/aether.log}"
export AETHER_LOG_MAX_MB="${AETHER_LOG_MAX_MB:-10}"
export AETHER_LOG_MAX_FILES="${AETHER_LOG_MAX_FILES:-5}"
export AETHER_LOG_REDACT="${AETHER_LOG_REDACT:-safe}"

echo "==========================================================================="
echo " Aether Nightly (macOS $(uname -m)) | EXPERIMENTAL BUILD - MAY HAVE BUGS"
echo " Auto H3->H2 Pool x${AETHER_H2_POOL} | Profile: ${AETHER_TLS_PROFILE} | Opener: ${AETHER_OPENER} | BBR2"
echo " SOCKS5: ${AETHER_SOCKS}   |   HTTP Proxy: ${AETHER_HTTP_PROXY}"
echo " Log:    ${AETHER_LOG_FILE} (redact=${AETHER_LOG_REDACT})"
echo "==========================================================================="
echo

exec "$BIN" "$@"
