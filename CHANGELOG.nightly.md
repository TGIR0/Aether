# Aether Nightly Changelog

> [!NOTE]
> All entries below are sanitized for public open-source sharing (no personal paths, private endpoints, user IPs, device IDs, or ISP names). Nightly builds are experimental and may contain bugs.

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
