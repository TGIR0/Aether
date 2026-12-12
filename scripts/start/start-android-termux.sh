#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${AETHER_DATA_DIR:-$HOME/.aether}"
mkdir -p "$DATA_DIR/logs"

if [ -x "$SCRIPT_DIR/aether" ]; then
  BIN="$SCRIPT_DIR/aether"
elif [ -n "${PREFIX:-}" ] && [ -x "$PREFIX/bin/aether" ]; then
  BIN="$PREFIX/bin/aether"
elif command -v aether >/dev/null 2>&1; then
  BIN="$(command -v aether)"
else
  echo "[ERROR] 'aether' binary not found in $SCRIPT_DIR or \$PREFIX/bin." >&2
  echo "Extract aether-android-arm64.tar.gz (or armv7/x86_64) into Termux first." >&2
  exit 1
fi

chmod +x "$BIN" 2>/dev/null || true
if [ -d "$SCRIPT_DIR/pt" ]; then
  chmod +x "$SCRIPT_DIR/pt"/* 2>/dev/null || true
  export AETHER_TOR_PT_DIR="${AETHER_TOR_PT_DIR:-$SCRIPT_DIR/pt}"
fi

unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

# Mobile/Termux-tuned frontier defaults (safe cellular MTU 1280, lighter H2 pool & log cap)
export AETHER_AUTO="${AETHER_AUTO:-1}"
export AETHER_IP="${AETHER_IP:-v4}"
export AETHER_H2_POOL="${AETHER_H2_POOL:-2}"
export AETHER_QUIC_CC="${AETHER_QUIC_CC:-bbr2}"
export AETHER_QUIC_KEEPALIVE_SECS="${AETHER_QUIC_KEEPALIVE_SECS:-20}"
export AETHER_MASQUE_MTU="${AETHER_MASQUE_MTU:-1280}"
export AETHER_MASQUE_SNI="${AETHER_MASQUE_SNI:-www.cloudflare.com}"
export AETHER_OPENER="${AETHER_OPENER:-auto}"
export AETHER_NOIZE="${AETHER_NOIZE:-off}"
export AETHER_TLS_PROFILE="${AETHER_TLS_PROFILE:-chrome}"
export AETHER_DISABLE_SESSION_TICKET="${AETHER_DISABLE_SESSION_TICKET:-1}"
export AETHER_HEALTH_PROBE_SECS="${AETHER_HEALTH_PROBE_SECS:-25}"
export AETHER_HEALTH_PROBE_FAILS="${AETHER_HEALTH_PROBE_FAILS:-2}"
export AETHER_PERF_PROFILE="${AETHER_PERF_PROFILE:-auto}"
export AETHER_DNS="${AETHER_DNS:-1.1.1.1,1.0.0.1}"
export AETHER_SOCKS="${AETHER_SOCKS:-127.0.0.1:1819}"
export AETHER_HTTP_PROXY="${AETHER_HTTP_PROXY:-127.0.0.1:1820}"
export AETHER_STATS="${AETHER_STATS:-1}"
export AETHER_STATS_SECS="${AETHER_STATS_SECS:-60}"
export AETHER_LOG_FILE="${AETHER_LOG_FILE:-$DATA_DIR/logs/aether.log}"
export AETHER_LOG_MAX_MB="${AETHER_LOG_MAX_MB:-5}"
export AETHER_LOG_MAX_FILES="${AETHER_LOG_MAX_FILES:-3}"
export AETHER_LOG_REDACT="${AETHER_LOG_REDACT:-safe}"

echo "==========================================================================="
echo " Aether Nightly (Android/Termux $(uname -m)) | EXPERIMENTAL - MAY HAVE BUGS"
echo " Auto H3->H2 Pool x${AETHER_H2_POOL} | Profile: ${AETHER_TLS_PROFILE} | MTU: ${AETHER_MASQUE_MTU}"
echo " Data:   ${DATA_DIR}"
echo " SOCKS5: ${AETHER_SOCKS}   |   HTTP Proxy: ${AETHER_HTTP_PROXY}"
echo "==========================================================================="
echo

exec "$BIN" --data-dir "$DATA_DIR" "$@"
