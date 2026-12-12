# Aether Nightly Changelog

> [!NOTE]
> All entries below are sanitized for public open-source sharing (no personal paths, endpoints, IPs, device IDs, or network identifiers). Nightly builds are experimental and may contain bugs.

## 2026-12-12

### Fixes
- **MASQUE HTTP/3 (QUIC):** Stopped caching and re-offering TLS 1.3 session tickets across MASQUE QUIC handshakes (`conn.set_session`). Cloudflare's MASQUE mTLS edge always returns `resumed=false`, and re-offering a ~1.3 KB cached ticket bloated the post-quantum ClientHello to 3 Initial packets, causing 30s startup timeouts right after probe verification succeeded. Chrome's wire JA4 (`session_ticket` extension) remains intact.
- **Pre-Handshake Evasion & `KeptOpen`:** Fixed `send_pre_handshake_evasion` so `--quic-primer off` no longer suppresses `--opener` (STUN / QUIC-v2) when `--noize` is off, and disabled `KeptOpen` STUN injection when a non-opener (`--noize` / `--quic-primer`) strategy is active to avoid mid-flow protocol mismatches.
- **Opener Clock Safety:** Switched `KeptOpen` idle tracking from wall-clock `SystemTime` to monotonic `Instant` so NTP/clock adjustments cannot misfire idle STUN refreshes.

### Packaging & Documentation
- **Nightly Release Pipeline:** Switched automated builds to the rolling `nightly` pre-release tag with prominent experimental/bug warnings and embedded sanitized changelogs.
- **Device Starter Scripts:** Added ready-to-run launchers under `scripts/start/` for Windows, Linux, macOS, Android (Termux), OpenWrt (`musl` POSIX `sh`), and Docker, bundled inside platform archives.
- **Bilingual README:** Updated `README.md` and `README.fa.md` with architecture overview, device quick-start tables, and feature guides.

### خلاصه فارسی (`2026-12-12`)
- **رفع باگ قطعی HTTP/3 پس از اسکن:** کش و ارسال مجدد تیکت TLS 1.3 روی MASQUE QUIC حذف شد (لبه‌های mTLS کلودفلر همیشه `resumed=false` برمی‌گردانند و ارسال تیکت ~۱.۳ کیلوبایتی باعث باد کردن ClientHello پساکوانتومی به ۳ پکت Initial و تایم‌اوت ۳۰ ثانیه‌ای می‌شد)؛ در حالی که فینگرپرینت JA4 کروم دست‌نخورده باقی می‌ماند.
- **هماهنگی Opener و Noize:** رفع باگی که باعث می‌شد `--quic-primer off` ارسال STUN opener را هم متوقف کند، جلوگیری از تزریق STUN وسط فلوهای `--noize`، و تبدیل تایمر `KeptOpen` به ساعت یکنواخت (`Instant`).
- **پکیجینگ و مستندات:** انتقال بیلدها به ریلیز آزمایشی `nightly` با چنجلاگ ایمن و سانسورشده، افزودن اسکریپت‌های استارت همه دستگاه‌ها در `scripts/start/` و بازنویسی کامل `README.md` و `README.fa.md`.
