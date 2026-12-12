@echo off
setlocal EnableExtensions
cd /d "%~dp0"

rem Auto-swap staged update binary if present (zero-downtime personal update flow)
if exist "aether-next.exe" move /y "aether-next.exe" "aether.exe" >nul 2>&1
if exist "aether-new.exe" move /y "aether-new.exe" "aether.exe" >nul 2>&1

if not exist "aether.exe" (
  echo [ERROR] aether.exe not found in "%~dp0".
  echo Download aether-windows-x86_64.zip from the nightly release and extract here.
  pause
  exit /b 1
)

rem Clear inherited proxy vars so Aether never dials through itself
set "HTTP_PROXY="
set "HTTPS_PROXY="
set "ALL_PROXY="
set "http_proxy="
set "https_proxy="
set "all_proxy="

rem --- Frontier defaults (override any variable before launching, or pass CLI flags) ---
if not defined AETHER_AUTO set "AETHER_AUTO=1"
if not defined AETHER_IP set "AETHER_IP=v4"
if not defined AETHER_H2_POOL set "AETHER_H2_POOL=4"
if not defined AETHER_QUIC_CC set "AETHER_QUIC_CC=bbr2"
if not defined AETHER_QUIC_KEEPALIVE_SECS set "AETHER_QUIC_KEEPALIVE_SECS=15"
if not defined AETHER_MASQUE_MTU set "AETHER_MASQUE_MTU=1350"
if not defined AETHER_MASQUE_SNI set "AETHER_MASQUE_SNI=www.cloudflare.com"
if not defined AETHER_OPENER set "AETHER_OPENER=auto"
if not defined AETHER_NOIZE set "AETHER_NOIZE=off"
if not defined AETHER_TLS_PROFILE set "AETHER_TLS_PROFILE=chrome"
rem Workaround: Cloudflare MASQUE mTLS never resumes QUIC (resumed=false), and re-offering
rem the 1307B cached ticket bloats PQ ClientHello to 3 Initial packets and stalls H3.
if not defined AETHER_DISABLE_SESSION_TICKET set "AETHER_DISABLE_SESSION_TICKET=1"
if not defined AETHER_HEALTH_PROBE_SECS set "AETHER_HEALTH_PROBE_SECS=20"
if not defined AETHER_HEALTH_PROBE_FAILS set "AETHER_HEALTH_PROBE_FAILS=2"
if not defined AETHER_PERF_PROFILE set "AETHER_PERF_PROFILE=auto"
if not defined AETHER_DNS set "AETHER_DNS=1.1.1.1,1.0.0.1"
if not defined AETHER_SOCKS set "AETHER_SOCKS=127.0.0.1:1819"
if not defined AETHER_HTTP_PROXY set "AETHER_HTTP_PROXY=127.0.0.1:1820"
if not defined AETHER_STATS set "AETHER_STATS=1"
if not defined AETHER_STATS_SECS set "AETHER_STATS_SECS=60"
if not defined AETHER_LOG_FILE set "AETHER_LOG_FILE=logs\aether.log"
if not defined AETHER_LOG_MAX_MB set "AETHER_LOG_MAX_MB=10"
if not defined AETHER_LOG_MAX_FILES set "AETHER_LOG_MAX_FILES=5"
if not defined AETHER_LOG_REDACT set "AETHER_LOG_REDACT=safe"

echo ===========================================================================
echo  Aether Nightly (Windows x86_64)  ^|  EXPERIMENTAL BUILD - MAY HAVE BUGS
echo  Auto H3-^>H2 Pool x%AETHER_H2_POOL% ^| Profile: %AETHER_TLS_PROFILE% ^| Opener: %AETHER_OPENER% ^| BBR2
echo  SOCKS5: %AETHER_SOCKS%   ^|   HTTP Proxy: %AETHER_HTTP_PROXY%
echo  Log:    %AETHER_LOG_FILE% (redact=%AETHER_LOG_REDACT%)
echo ===========================================================================
echo.

aether.exe %*
set "RC=%errorlevel%"

echo.
echo Aether exited (code %RC%).
pause
exit /b %RC%
