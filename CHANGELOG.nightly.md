# Aether Nightly Changelog

> [!NOTE]
> All entries below are sanitized for public open-source sharing (no personal paths, private endpoints, user IPs, device IDs, or ISP names). Nightly builds are experimental and may contain bugs.

## nightly-2026.12.26-d3c4377 (2026-12-26 19:31:14 UTC)
_Changes since `nightly-2026.12.19-72da100` (sanitized automatic changelog):_

### Fixes
- `d3c4377` fix(prober): keep .198/.199 pairing aligned via interleave_ips
- `7da8fd6` fix(auto,prober): stride across both consumer /24s instead of stale 297-IP snapshot

### CI, Docs & Maintenance
- `b125df5` test(prober): use as_chunks::<2>() for Rust 1.101 clippy

### خلاصه فارسی (`nightly-2026.12.26-d3c4377`)
- مجموع تغییرات سانسورشده در این نسخه: **3** کامیت (قابلیت جدید: 0 · رفع باگ: 2 · بهینه‌سازی: 0 · مستندات/CI: 1).
- `d3c4377`: fix(prober): keep .198/.199 pairing aligned via interleave_ips
- `b125df5`: test(prober): use as_chunks::<2>() for Rust 1.101 clippy
- `7da8fd6`: fix(auto,prober): stride across both consumer /24s instead of stale 297-IP snapshot

## nightly-2026.12.19-72da100 (2026-12-19 09:48:06 UTC)
_Changes since `nightly-2026.12.14-17a003b` (sanitized automatic changelog):_

### Features
- `72da100` feat(masque,h2_pool,auto,prober): instant-first-slot H2 pool backfill, EWMA RTT pick, per-slot watchdog, ZT .197 seeds, and fast --auto UDP pre-check

### Fixes
- `0b6a23c` fix(aethernoize,cli): emit --noize dtls warning only on explicit CLI selection
- `f7758e6` fix(masque_h2): raw-retry-first on explicit fragment=0 and 3s TLS stage bound
- `9a7b03c` fix(watchdog): cap UDP DNS size probe at 512B and add per-slot health probe

### خلاصه فارسی (`nightly-2026.12.19-72da100`)
- مجموع تغییرات سانسورشده در این نسخه: **4** کامیت (قابلیت جدید: 1 · رفع باگ: 3 · بهینه‌سازی: 0 · مستندات/CI: 0).
- `72da100`: feat(masque,h2_pool,auto,prober): instant-first-slot H2 pool backfill, EWMA RTT pick, per-slot watchdog, ZT .197 seeds, and fast --auto UDP pre-check
- `0b6a23c`: fix(aethernoize,cli): emit --noize dtls warning only on explicit CLI selection
- `f7758e6`: fix(masque_h2): raw-retry-first on explicit fragment=0 and 3s TLS stage bound
- `9a7b03c`: fix(watchdog): cap UDP DNS size probe at 512B and add per-slot health probe

## nightly-2026.12.14-17a003b (2026-12-14 14:29:28 UTC)
_Changes since `nightly-2026.12.12-18647d2` (sanitized automatic changelog):_

### Fixes
- `eb1f50d` fix(gool): Box::pin run_warp_in_warp to satisfy clippy::large_futures
- `f4fee6d` fix(handoff,mim): pass target IPv4/port to nat64::answers_udp and construct Route directly

### CI, Docs & Maintenance
- `17a003b` revert(mim,handoff): remove H2-carried inner QUIC migration (falsified on live Cloudflare WARP egress), keep verified Phase N3
- `1b9d513` handoff, nat64, mim, doctor: raw-UDP NAT64 handoff, H2-carried inner QUIC migration, ingress-nat64, gool-classic NAT64, and doctor --nat64

### خلاصه فارسی (`nightly-2026.12.14-17a003b`)
- مجموع تغییرات سانسورشده در این نسخه: **4** کامیت (قابلیت جدید: 0 · رفع باگ: 2 · بهینه‌سازی: 0 · مستندات/CI: 2).
- `17a003b`: revert(mim,handoff): remove H2-carried inner QUIC migration (falsified on live Cloudflare WARP egress), keep verified Phase N3
- `eb1f50d`: fix(gool): Box::pin run_warp_in_warp to satisfy clippy::large_futures
- `f4fee6d`: fix(handoff,mim): pass target IPv4/port to nat64::answers_udp and construct Route directly
- `1b9d513`: handoff, nat64, mim, doctor: raw-UDP NAT64 handoff, H2-carried inner QUIC migration, ingress-nat64, gool-classic NAT64, and doctor --nat64

## nightly-2026.12.12-18647d2 (2026-12-12 22:23:22 UTC)
_Changes since `nightly-2026.12.12-34a324d` (sanitized automatic changelog):_

### Fixes
- `18647d2` fix(mim,nat64): stop warning that --nat64 is ignored on MASQUE-in-MASQUE

### خلاصه فارسی (`nightly-2026.12.12-18647d2`)
- مجموع تغییرات سانسورشده در این نسخه: **1** کامیت (قابلیت جدید: 0 · رفع باگ: 1 · بهینه‌سازی: 0 · مستندات/CI: 0).
- `18647d2`: fix(mim,nat64): stop warning that --nat64 is ignored on MASQUE-in-MASQUE

## nightly-2026.12.12-34a324d (2026-12-12 22:17:40 UTC)
_Changes since `nightly-2026.12.12-55aef28` (sanitized automatic changelog):_

### Features
- `34a324d` feat(handoff,nat64): add --handshake-via nat64 and live DE NAT64 prefix

### خلاصه فارسی (`nightly-2026.12.12-34a324d`)
- مجموع تغییرات سانسورشده در این نسخه: **1** کامیت (قابلیت جدید: 1 · رفع باگ: 0 · بهینه‌سازی: 0 · مستندات/CI: 0).
- `34a324d`: feat(handoff,nat64): add --handshake-via nat64 and live DE NAT64 prefix

## nightly-2026.12.12-55aef28 (2026-12-12 21:12:04 UTC)
_Changes since `nightly-2026.12.12-19846ac` (sanitized automatic changelog):_

### Features
- `1effe5f` feat(mim,nat64): dial inner MASQUE hop through public NAT64 on H2 and H3

### CI, Docs & Maintenance
- `55aef28` test(auto_transport): align verified anchor order with .2-first H2 gateways
- `6ba6360` test(mim): use Range::contains in NAT64 MTU budget test

### خلاصه فارسی (`nightly-2026.12.12-55aef28`)
- مجموع تغییرات سانسورشده در این نسخه: **3** کامیت (قابلیت جدید: 1 · رفع باگ: 0 · بهینه‌سازی: 0 · مستندات/CI: 2).
- `55aef28`: test(auto_transport): align verified anchor order with .2-first H2 gateways
- `6ba6360`: test(mim): use Range::contains in NAT64 MTU budget test
- `1effe5f`: feat(mim,nat64): dial inner MASQUE hop through public NAT64 on H2 and H3

## nightly-2026.12.12-19846ac (2026-12-12 20:41:09 UTC)
_Changes since `nightly-2026.12.12-9a67ed9` (sanitized automatic changelog):_

### CI, Docs & Maintenance
- `19846ac` fix,perf(quic,routing,security,doctor): wave-3 lens-RL hardening, jittered keepalives, O(N log N) trie, and secret zeroization

### خلاصه فارسی (`nightly-2026.12.12-19846ac`)
- مجموع تغییرات سانسورشده در این نسخه: **1** کامیت (قابلیت جدید: 0 · رفع باگ: 0 · بهینه‌سازی: 0 · مستندات/CI: 1).
- `19846ac`: fix,perf(quic,routing,security,doctor): wave-3 lens-RL hardening, jittered keepalives, O(N log N) trie, and secret zeroization

## nightly-2026.12.12-9a67ed9 (2026-12-12 20:17:39 UTC)
_Changes since `nightly-2026.12.12-9c45cdd` (sanitized automatic changelog):_

### Fixes
- `9a67ed9` fix(routing): preserve RFC 1918 intranet SNI-direct while keeping loopback/metadata guards

### CI, Docs & Maintenance
- `209a46c` fix,perf(core,ffi,security): resolve 15 lens-RL findings across hot-path, FFI, routing, and ephemeral hygiene

### خلاصه فارسی (`nightly-2026.12.12-9a67ed9`)
- مجموع تغییرات سانسورشده در این نسخه: **2** کامیت (قابلیت جدید: 0 · رفع باگ: 1 · بهینه‌سازی: 0 · مستندات/CI: 1).
- `9a67ed9`: fix(routing): preserve RFC 1918 intranet SNI-direct while keeping loopback/metadata guards
- `209a46c`: fix,perf(core,ffi,security): resolve 15 lens-RL findings across hot-path, FFI, routing, and ephemeral hygiene

## nightly-2026.12.12-9c45cdd (2026-12-12 19:31:30 UTC)
_Changes since `nightly-2026.12.12-16e95f1` (sanitized automatic changelog):_

### CI, Docs & Maintenance
- `9c45cdd` fix(routing),ci: preserve commas in regexp rules and add armv7-musl nightly target

### خلاصه فارسی (`nightly-2026.12.12-9c45cdd`)
- مجموع تغییرات سانسورشده در این نسخه: **1** کامیت (قابلیت جدید: 0 · رفع باگ: 0 · بهینه‌سازی: 0 · مستندات/CI: 1).
- `9c45cdd`: fix(routing),ci: preserve commas in regexp rules and add armv7-musl nightly target

## nightly-2026.12.12-16e95f1 (2026-12-12 19:12:58 UTC)
_Sanitized automatic nightly snapshot:_

### Features
- `797211a` feat(quic,opener,doctor): add QUIC loss H3->H2 demotion, polymorphic ICE STUN, safe gfw decoy, multi-subnet probes, and doctor --dpi

### Fixes
- `e3134e7` fix(quic): preserve primer=off suppression unless --opener is explicitly set
- `3a7dab5` fix(quic,opener): remove harmful MASQUE QUIC ticket cache, coordinate opener/noize, and add sanitized nightly changelog

### CI, Docs & Maintenance
- `16e95f1` ci(fork): automate versioned nightly releases and sanitized changelog on main
- `cc832ee` test(quic): allow polymorphic RFC 8445 ICE length up to 148B in migration primer test
- `30f0a69` test(opener): allow 88-byte minimal RFC 8445 ICE packet when optional attrs are omitted
- `f5b897a` docs,scripts: add multi-device starter scripts and bilingual README for nightly fork
- `2bb4b32` style(socks): use is_ascii_uppercase in peek_is_http_proxy
- `88393a6` release: 2.5.0
- `6de3ac4` release: leave the text of a release to be written by hand
- `abdfbba` docs: describe openers, exits abroad and the server name list
- `4214536` socks: apply the routing rules on Tor's and Psiphon's proxies

### خلاصه فارسی (`nightly-2026.12.12-16e95f1`)
- مجموع تغییرات سانسورشده در این نسخه: **12** کامیت (قابلیت جدید: 1 · رفع باگ: 2 · بهینه‌سازی: 0 · مستندات/CI: 9).
- `16e95f1`: ci(fork): automate versioned nightly releases and sanitized changelog on main
- `cc832ee`: test(quic): allow polymorphic RFC 8445 ICE length up to 148B in migration primer test
- `30f0a69`: test(opener): allow 88-byte minimal RFC 8445 ICE packet when optional attrs are omitted
- `797211a`: feat(quic,opener,doctor): add QUIC loss H3->H2 demotion, polymorphic ICE STUN, safe gfw decoy, multi-subnet probes, and doctor --dpi
- `e3134e7`: fix(quic): preserve primer=off suppression unless --opener is explicitly set
- ... و 7 تغییر دیگر در فهرست بالا.

## 2026-12-12 (r2 — Empirical Anti-DPI & Quality Guard Update)

### Anti-DPI & Adaptive Transport
- **Quality-Aware `--auto` H3 → H2 Demotion (`quic.rs`, `auto_transport.rs`):** Added a rolling QUIC packet-loss guard (`AETHER_QUIC_MAX_LOSS_PCT`, default `25%`). When HTTP/3 connects on a heavily throttled UDP network (`>= 25%` sustained loss across two telemetry windows, or `>= 35%` over `>= 80` packets), Aether now closes the degraded H3 path and demotes immediately to the HTTP/2 tunnel pool instead of stalling downloads at `0 B/s`.
- **Polymorphic RFC 8445 WebRTC ICE STUN (`opener.rs`):** Upgraded the STUN opener to randomize `USERNAME` lengths, valid peer-reflexive `PRIORITY`, optional `0xc057` / `USE-CANDIDATE` attributes (varying total length across `96..136B` instead of static `108B`), `1..6ms` inter-packet jitter, and `12..18s` monotonic (`Instant`) `KeptOpen` idle refresh intervals.
- **Removed `DTLS 1.2` Default Self-Sabotage (`aethernoize.rs`):** Switched `--noize gfw` from `DTLS 1.2` (`16 fe fd`, which some ISP DPIs actively block) to polymorphic WebRTC ICE STUN, and added a warning if `--noize dtls` is selected explicitly.
- **Adaptive TCP Framing Fallback (`masque_h2.rs`):** Added non-ECH TLS-record byte-1 splitting (`stage 5`) to the automatic H2 fallback ladder while keeping unfragmented `plain` first (`stage 0`) so networks that actively RST TCP fragmentation are never penalized.
- **Multi-Subnet Endpoint Diversity (`prober.rs`, `doctor.rs`):** Prioritized `162.159.199.x` alongside `162.159.198.x` in verified anchors and added `.199.x` + STUN-ICE probes to `aether doctor` so subnet-selective blocks no longer trigger false negatives.
- **Built-in Active DPI Profiler (`aether doctor --dpi [--json]`):** Added a fast read-only DPI fingerprint command that checks UDP/53 DNS hijacking, `.198` vs `.199` UDP reachability (`bare` / `stun-ice` / `dtls`), 10-packet UDP burst loss, and TCP/TLS fragmentation RST behavior, then outputs a tailored launch command.

### Fixes (Included from r1)
- **MASQUE HTTP/3 (QUIC):** Removed harmful TLS 1.3 session-ticket caching/replay (`conn.set_session`) on MASQUE QUIC handshakes (Cloudflare mTLS always returns `resumed=false`, and re-offering a ~1.3 KB ticket bloated PQ ClientHello to 3 Initial packets and stalled H3 after probing) while preserving Chrome's wire JA4.
- **Pre-Handshake Opener Coordination:** Fixed `--quic-primer off` precedence with explicit `--opener`, and prevented `KeptOpen` from injecting STUN into active `--noize` flows.

### خلاصه فارسی (`2026-12-12 r2`)
- **تنزل هوشمند H3 → H2 هنگام پکت‌لاس سنگین UDP:** اگر H3 وصل شود ولی زیر بار دچار افت پکت پایدار (`>=25%` یا `>=35%` شدید) شود، `--auto` به‌صورت خودکار به استخر HTTP/2 سوییچ می‌کند تا دانلود روی `0 B/s` قفل نشود.
- **ارتقای STUN به Polymorphic WebRTC ICE و حذف `DTLS 1.2` از حالت پیش‌فرض `gfw`:** طول، attributeها، فاصله زمانی (`1..6ms`) و تایمر یکنواخت `KeptOpen` (`12..18s`) تصادفی شدند و `DTLS 1.2` (که در برخی DPIها فلو را می‌سوزاند) از پروفایل `gfw` کنار گذاشته شد.
- **تنوع رنج IP و فالبک کامل TCP بدون جریمه RST:** اولویت‌دهی `.199.x` کنار `.198.x` در اسکنر و `doctor`، و افزودن `tls-record-byte1` به نردبان فالبک H2 با حفظ اولویت `plain`.
- **پروفایلر داخلی DPI (`aether doctor --dpi`):** تشخیص سریع مسمومیت DNS، مقایسه `.198` در برابر `.199`، نرخ افت پکت UDP، و تشخیص جریمه RST روی تکه‌سازی TCP همراه با چاپ دستور اجرای بهینه.
- **فیکس‌های قبلی:** رفع قطعی H3 ناشی از کش تیکت TLS 1.3 و اصلاح هماهنگی `opener`/`noize`/`KeptOpen`.
