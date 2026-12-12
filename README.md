# Aether

![Aether](Docs/Aether_ar.png)

**[فارسی (Persian README)](README.fa.md)** · **[Nightly Releases (Experimental)](https://github.com/TGIR0/Aether/releases/tag/nightly)** · **[Nightly Changelog](CHANGELOG.nightly.md)** · **[Starter Scripts](scripts/start/)** · **[SDK v2 & C-ABI](Docs/SDK.md)** · **[Full Guide (EN)](Docs/DOCS.en.md)** · **[راهنمای کامل (FA)](Docs/DOCS.fa.md)** · **[Security](SECURITY.md)**

> [!CAUTION]
> **Experimental Fork & Nightly Builds (`nightly` tag)**
>
> This repository (`TGIR0/Aether`) is an active development fork of **[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether)** (rebased on upstream `v2.5.0`) testing frontier anti-DPI, transport, routing, security, and mobile SDK changes before upstream review.
>
> All prebuilt binaries published under the rolling [`nightly`](https://github.com/TGIR0/Aether/releases/tag/nightly) tag and per-commit versioned `nightly-YYYY.MM.DD-<sha>` snapshots (auto-built with sanitized [`CHANGELOG.nightly.md`](CHANGELOG.nightly.md) on every push to `main`) **may contain bugs, regressions, or breaking changes**. If you want an audited stable release, download from [CluvexStudio/Aether Releases](https://github.com/CluvexStudio/Aether/releases/latest).

---

## What is Aether?

Aether is a Rust userspace censorship-circumvention client built around **Cloudflare WARP (MASQUE over HTTP/3 & HTTP/2, plus WireGuard)**. It discovers working endpoints automatically, verifies real end-to-end data transfer before opening the local proxy, and adapts to hostile networks with Deep Packet Inspection (DPI), UDP throttling, SNI filtering, and active TCP resets.

```mermaid
flowchart LR
    Apps["Apps / Browsers / V2Ray / System"] --> Inbound["Local Inbound\nSOCKS5 + HTTP CONNECT + UDP/UoT\nor Native L3 TUN (--tun)"]
    Inbound --> Router["Router & DNS\nTrie Rules · TLS/QUIC SNI Sniff\nDoH/DoT Cache · FakeIP v4/v6"]
    Router --> Transport["Auto Transport (--auto)\nH3 (QUIC BBR2) -> H2 Pool (x4)\nWireGuard · --gool · --mim · Tor · Psiphon"]
    Transport --> Evasion["Anti-DPI Layer\nChrome 154 PQ JA4 · DNS-free ECH\nSTUN ICE Opener / RFC Noize\nTCP OOB · TLS Record Split"]
    Evasion --> Edge["Cloudflare WARP Edge\nDirect or Geo-Migrated (--handshake-via / --oob-region)"]
```

---

## Quick Start (All Supported Devices)

Ready-to-run starter scripts live in [`scripts/start/`](scripts/start/) and are bundled inside every [`nightly`](https://github.com/TGIR0/Aether/releases/tag/nightly) archive. Every script configures safe defaults (`--auto` H3→H2 pool fallback, Chrome 154 PQ TLS profile, BBR2, rotating redacted logs, loopback-only proxy bind) and forwards any extra CLI flags you pass to it.

| Device / OS | Nightly Archive | Starter Script | Local Proxy (Default) |
| --- | --- | --- | --- |
| **Windows (x86_64)** | `aether-windows-x86_64.zip` | [`start-windows.bat`](scripts/start/start-windows.bat) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **Linux (x86_64 glibc)** | `aether-linux-x86_64.tar.gz` | [`start-linux.sh`](scripts/start/start-linux.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **macOS (Apple Silicon / Intel)** | `aether-macos-arm64.tar.gz` / `aether-macos-x86_64.tar.gz` | [`start-macos.sh`](scripts/start/start-macos.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **Android (Termux + SDK v2)** | `aether-android-arm64.tar.gz` / `armv7` / `x86_64` | [`start-android-termux.sh`](scripts/start/start-android-termux.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **OpenWrt / Static Linux (musl)** | `aether-linux-aarch64-musl.tar.gz` / `armv7-musl` / `x86_64-musl` | [`start-openwrt.sh`](scripts/start/start-openwrt.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **Docker** | Build via `Dockerfile` | [`start-docker.sh`](scripts/start/start-docker.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |

### 1. Windows
1. Download `aether-windows-x86_64.zip` from the [`nightly` release](https://github.com/TGIR0/Aether/releases/tag/nightly) and extract it.
2. Double-click `start-windows.bat` (or pass extra flags from terminal, e.g. `start-windows.bat --h2` or `start-windows.bat doctor`).
3. Point your browser or proxy app to `socks5h://127.0.0.1:1819` or `http://127.0.0.1:1820`.

### 2. Linux
```bash
tar -xzf aether-linux-x86_64.tar.gz
chmod +x aether start-linux.sh
./start-linux.sh
```

### 3. macOS (Apple Silicon & Intel)
```bash
# Use arm64 for M1/M2/M3/M4, or x86_64 for Intel
tar -xzf aether-macos-arm64.tar.gz
chmod +x aether start-macos.sh
./start-macos.sh   # automatically clears com.apple.quarantine
```

### 4. Android (Termux)
```bash
tar -xzf aether-android-arm64.tar.gz
chmod +x aether start-android-termux.sh
./start-android-termux.sh
```
The Android archives also ship `libaether.so` (16 KB page-aligned for Android 15+, zero `libc++_shared.so` dependency), `include/aether.h`, and `aether_sdk_smoke` for app developers. See [`Docs/SDK.md`](Docs/SDK.md).

### 5. OpenWrt / Routers (Static `musl`)
Check router CPU with `uname -m` (`aarch64` or `x86_64`; MIPS is not supported):
```sh
tar -xzf aether-linux-aarch64-musl.tar.gz
mv aether /usr/bin/aether
chmod +x /usr/bin/aether start-openwrt.sh
./start-openwrt.sh
```
`start-openwrt.sh` uses strict POSIX `sh`, runs with `AETHER_PERF_PROFILE=ultralow`, stores your WARP identity persistently in `/etc/aether`, and writes small rotating logs in `/tmp/aether.log` (RAM) to avoid flash wear. For boot service setup, see [`Docs/OPENWRT.en.md`](Docs/OPENWRT.en.md).

### 6. Docker
```bash
./scripts/start/start-docker.sh
```
Persists WARP identity in Docker volume `aether-data:/data` and exposes proxy ports on `127.0.0.1` only.

### Verify Your Tunnel
```bash
curl -x socks5h://127.0.0.1:1819 https://www.cloudflare.com/cdn-cgi/trace
```
You should see `warp=on` and a Cloudflare colo code (e.g. `colo=FRA` or `colo=ARN`).

---

## Architecture & Feature Guide (Learn How Aether Works)

### 1. Adaptive Transport (`--auto`, HTTP/3 QUIC & HTTP/2 Pool)
- **MASQUE over HTTP/3 (QUIC):** Lowest latency, BBR2 congestion control (`--quic-cc bbr2`), batched UDP I/O (`GSO`/`GRO`), passive NAT rebinding port migration, and degraded uplink MTU protection (`1147..1452B`).
- **MASQUE over HTTP/2 (TCP) + Tunnel Pool (`--h2-pool 4`):** When UDP/QUIC is blocked or suffers heavy packet loss (>30%), `--auto` automatically rotates to HTTP/2 over TCP and shards flows across up to 8 parallel H2 tunnels to eliminate TCP head-of-line blocking and auto-respawn any slot killed by DPI RSTs.
- **End-to-End Validation:** Aether never exposes SOCKS5 just because a TLS handshake succeeded — it probes real DNS/IP traffic inside the tunnel first, and a background watchdog (`--health-probe-secs`) reconnects if the tunnel turns into a silent blackhole.

### 2. Anti-DPI & Censorship Evasion
- **Wire-Verified Browser TLS Profiles (`--tls-profile`):** Imitates real `chrome` (Chrome 154 PQ `X25519MLKEM768`, ALPS `0x44cd`, GREASE sigalgs), `chrome-chacha20`, `firefox` (160), `safari` (27.0), `semi-python`, or `semi-go`.
- **Encrypted Client Hello (ECH):** DNS-free RFC 9849 `retry_configs` bootstrap with Byte-1 record splitting and HelloRetryRequest handling.
- **TCP/TLS Desync (`--h2`):** Supports unprivileged TCP OOB (`--tcp-oob`), coalesced TLS record splitting (`--tls-record-merge`), and zero-length record fragmentation (`--tls-0len`) to confuse stateful SNI extractors.
- **QUIC Openers (`--opener`) & RFC Decoys (`--noize`):**
  - `--opener auto` (default in starter scripts): sends RFC 8445 WebRTC/ICE STUN connectivity checks (`v2.5.0`) + QUIC v2 version-negotiation bait and refreshes idle flows (`KeptOpen`) after 15s of silence.
  - `--noize stealth|firewall|gfw|stun|0rtt|dtls|dns|ntp|ikev2`: polymorphic RFC-authentic UDP decoys with variable lengths and randomized jitter (supports both H3 and WireGuard).

### 3. Foreign Exit & Chaining
- **Geo-Migration (`--handshake-via DE` / `--oob-region auto|DE`):** Performs the initial handshake through a foreign helper/proxy so Cloudflare assigns a foreign edge, then migrates traffic onto your direct line at full speed.
- **WireGuard & Nested Modes:** Classic WireGuard (`--wg`), WireGuard-over-MASQUE with NAT64 foreign exit (`--gool`), nested WireGuard (`--gool-classic`), MASQUE-in-MASQUE (`--mim`), plus built-in `--tor` and `--psiphon` (both exit and reverse carrier).
- **Multi-WAN Interface Pinning (`--egress-iface`):** Pins all outgoing sockets to a specific OS interface (`SO_BINDTODEVICE` on Linux, `IP_BOUND_IF` on macOS, `IP_UNICAST_IF` on Windows) without modifying system routes.

### 4. Local Inbound, Routing, DNS & L3 TUN
- **Unified Proxy:** SOCKS5 (TCP + UDP Associate + Sing-box/Xray `UoT` v1/v2 for QUIC/UDP forwarding) and HTTP CONNECT (`--http-proxy`), with optional `--proxy-auth` + `--allow-from` CIDR ACLs.
- **Native L3 TUN (`--tun`):** Cross-platform WinTun / `/dev/net/tun` / `utun` with crash-recovery route journal (`--cleanup`), IPv6 leak blocking (`--tun-block-ipv6`), and TLS/QUIC SNI sniffing for domain-based routing rules.
- **Built-in DNS & FakeIP:** DoH/DoT resolver with cache, stale-while-revalidate, and FakeIPv4 + FakeIPv6 (`fc00::/18`) synthesis.

### 5. Diagnostics, Security & Observability
- **Self-Diagnostics & DPI Profiler:** Run `aether doctor` (or `aether doctor --dpi [--json]`) to inspect clock skew, IPv4/IPv6 reachability, NAT64 prefix, UDP/53 DNS poisoning, `.198` vs `.199` UDP/STUN/DTLS behavior, and TCP fragmentation RST penalties — and get an auto-generated optimal launch command.
- **Structured & Redacted Logs:** Supports `--log-file`, automatic rotation (`--log-max-mb`, `--log-max-files`), `--log-format json`, and `--log-redact safe|strict` so tokens/keys/IPs are scrubbed before sharing logs.
- **Zero-Disk Mode:** Pass `--ephemeral` to run purely in RAM without touching disk.
- **Security Defaults:** Strict API TLS verification enabled by default, loopback-only listeners unless explicitly configured, and `0600` config ACLs.

---

## Common CLI Overrides

All starter scripts accept any flag or environment override without editing the script:

```bash
# Force HTTP/2 pool immediately (best when ISP heavily drops UDP/QUIC)
./start-linux.sh --h2

# Force HTTP/3 with aggressive polymorphic decoys
AETHER_OPENER=off AETHER_NOIZE=gfw ./start-linux.sh --h3

# Run read-only network diagnostics
./start-linux.sh doctor

# Bind outgoing traffic to a specific network adapter (e.g. USB tethering)
./start-linux.sh --egress-iface eth1

# Enable IPv6 auto-detection (Happy Eyeballs)
AETHER_IP=auto ./start-linux.sh

# Run with authentication before exposing proxy on LAN
AETHER_SOCKS=192.168.1.10:1819 AETHER_ALLOW_FROM=192.168.1.0/24 AETHER_PROXY_AUTH=user:strongpass ./start-linux.sh
```

---

## Building from Source

Requirements: latest stable Rust toolchain, C/C++ compiler, CMake, Ninja (plus NASM on Windows, Go 1.26+ for Tor/Psiphon transports).

```bash
cd aether
cargo build --release --locked --bin aether
```

Binary output: `aether/target/release/aether` (or `aether.exe` on Windows).

For deep documentation, see:
- [`Docs/DOCS.en.md`](Docs/DOCS.en.md) / [`Docs/DOCS.fa.md`](Docs/DOCS.fa.md) — full flag & architecture reference
- [`Docs/SDK.md`](Docs/SDK.md) — C-ABI SDK v2, Android JNI, iOS NetworkExtension, canonical JSON v2 schema
- [`Docs/OPENWRT.en.md`](Docs/OPENWRT.en.md) — OpenWrt init service & nftables setup
- [`SECURITY.md`](SECURITY.md) & [`CONTRIBUTING.md`](CONTRIBUTING.md)

## Credits & Upstream

Aether is created and maintained by **[CluvexStudio](https://github.com/CluvexStudio/Aether)**. Changes developed in this fork are continuously contributed back via Pull Requests to upstream.
