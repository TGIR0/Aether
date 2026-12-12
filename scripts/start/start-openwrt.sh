#!/bin/sh
# Strict POSIX sh launcher for OpenWrt / BusyBox routers (musl static binary).
# Keeps WARP identity on persistent /etc/aether and writes rotating logs to /tmp (RAM)
# so router flash storage is never worn out.
set -eu

DATA_DIR="${AETHER_DATA_DIR:-/etc/aether}"
mkdir -p "$DATA_DIR"

if [ -x "/usr/bin/aether" ]; then
  BIN="/usr/bin/aether"
elif [ -x "./aether" ]; then
  BIN="./aether"
else
  echo "[ERROR] aether binary not found at /usr/bin/aether or ./aether." >&2
  echo "Extract aether-linux-<arch>-musl.tar.gz and move 'aether' to /usr/bin/aether." >&2
  exit 1
fi

unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

# Router-safe frontier defaults (ultralow memory profile, MTU 1280, RAM-only logs)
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
export AETHER_PERF_PROFILE="${AETHER_PERF_PROFILE:-ultralow}"
export AETHER_DNS="${AETHER_DNS:-1.1.1.1,1.0.0.1}"
# Bind loopback by default. To expose on LAN, set AETHER_SOCKS=192.168.1.1:1819
# AND set AETHER_ALLOW_FROM=192.168.1.0/24 (and optionally AETHER_PROXY_AUTH).
export AETHER_SOCKS="${AETHER_SOCKS:-127.0.0.1:1819}"
export AETHER_HTTP_PROXY="${AETHER_HTTP_PROXY:-127.0.0.1:1820}"
# Uncomment if routing router traffic through tun2socks / hev-socks5-tunnel:
# export AETHER_MARK="${AETHER_MARK:-0xff}"
export AETHER_STATS="${AETHER_STATS:-1}"
export AETHER_STATS_SECS="${AETHER_STATS_SECS:-120}"
export AETHER_LOG_FILE="${AETHER_LOG_FILE:-/tmp/aether.log}"
export AETHER_LOG_MAX_MB="${AETHER_LOG_MAX_MB:-2}"
export AETHER_LOG_MAX_FILES="${AETHER_LOG_MAX_FILES:-2}"
export AETHER_LOG_REDACT="${AETHER_LOG_REDACT:-safe}"

echo "==========================================================================="
echo " Aether Nightly (OpenWrt $(uname -m)) | EXPERIMENTAL BUILD - MAY HAVE BUGS"
echo " Profile: ultralow | Auto H3->H2 Pool x${AETHER_H2_POOL} | Data: ${DATA_DIR}"
echo " SOCKS5: ${AETHER_SOCKS} | HTTP Proxy: ${AETHER_HTTP_PROXY}"
echo "==========================================================================="

exec "$BIN" --data-dir "$DATA_DIR" "$@"
