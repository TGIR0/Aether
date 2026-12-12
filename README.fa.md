# Aether (اتر)

![Aether](Docs/Aether_ar.png)

**[🇬🇧 English README](README.md)** · **[دانلود بیلدهای آزمایشی Nightly](https://github.com/TGIR0/Aether/releases/tag/nightly)** · **[تغییرات نسخه‌ها (Changelog)](CHANGELOG.nightly.md)** · **[اسکریپت‌های استارت تمام دستگاه‌ها](scripts/start/)** · **[مستندات SDK v2](Docs/SDK.md)** · **[راهنمای کامل](Docs/DOCS.fa.md)** · **[امنیت](SECURITY.md)**

> [!CAUTION]
> **هشدار مهم — فورک توسعه‌ای و بیلدهای آزمایشی (`nightly`)**
>
> این مخزن (`TGIR0/Aether`) فورک آزمایشی و در حال توسعه‌ی پروژه‌ی اصلی **[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether)** (به‌روزشده روی `v2.5.0`) برای پیاده‌سازی و تست تکنیک‌های جدید ضد-DPI، ترابری، مسیریابی، امنیت و SDK موبایل پیش از ادغام در نسخه رسمی است.
>
> تمام فایل‌های باینری در بخش ریلیز با تگ [`nightly`](https://github.com/TGIR0/Aether/releases/tag/nightly) و نسخه‌های خودکار `nightly-YYYY.MM.DD-<sha>` (که با هر تغییر روی `main` همراه با چنجلاگ سانسورشده [`CHANGELOG.nightly.md`](CHANGELOG.nightly.md) منتشر می‌شوند) **آزمایشی هستند و ممکن است باگ، خطا یا ناپایداری داشته باشند**. برای نسخه پایدار و رسمی از [ریلیزهای CluvexStudio/Aether](https://github.com/CluvexStudio/Aether/releases/latest) استفاده کنید.

---

## اتر (Aether) چیست؟

Aether یک کلاینت ضدسانسورِ نوشته‌شده با Rust بر پایه **Cloudflare WARP (پروتکل MASQUE روی HTTP/3 و HTTP/2 و همچنین WireGuard)** است. به‌طور خودکار گیت‌وی‌های سالم را پیدا می‌کند، پیش از باز کردن پراکسی محلی عبور واقعی داده (Data-Plane) را راستی‌آزمایی می‌کند و خودش را با شبکه‌های دارای DPI، محدودیت UDP، فیلتر SNI و ارسال RST تطبیق می‌دهد.

```mermaid
flowchart LR
    Apps["مرورگر / برنامه‌ها / V2Ray / سیستم"] --> Inbound["ورودی محلی\nSOCKS5 + HTTP CONNECT + UDP/UoT\nیا TUN بومی (--tun)"]
    Inbound --> Router["مسیریابی و DNS\nقواعد Trie · تشخیص SNI روی TLS/QUIC\nکش DoH/DoT · FakeIP v4/v6"]
    Router --> Transport["انتخاب خودکار ترابری (--auto)\nH3 (QUIC BBR2) -> استخر H2 (x4)\nWireGuard · --gool · --mim · Tor · Psiphon"]
    Transport --> Evasion["لایه ضد-DPI\nپروفایل Chrome 154 PQ · ECH بدون DNS\nSTUN ICE Opener / نویز RFC\nTCP OOB · تکه‌سازی رکورد TLS"]
    Evasion --> Edge["لبه Cloudflare WARP\nمستقیم یا خروج خارجی (--handshake-via / --oob-region)"]
```

---

## شروع سریع برای همه دستگاه‌های پشتیبانی‌شده

فایل‌های استارت آماده در پوشه‌ی [`scripts/start/`](scripts/start/) قرار دارند و داخل بسته‌ی هر پلتفرم در ریلیز [`nightly`](https://github.com/TGIR0/Aether/releases/tag/nightly) هم گنجانده شده‌اند. تمام این فایل‌ها با بهترین تنظیمات پیش‌فرض (`--auto` با سوییچ خودکار H3→H2 Pool، پروفایل TLS کروم PQ، کنترل ازدحام BBR2، لاگ چرخشی با سانسور خودکار اطلاعات حساس، و بایند امن روی `127.0.0.1`) آماده شده‌اند و هر فلگ اضافی که بدهید مستقیماً به `aether` منتقل می‌کنند.

| دستگاه / سیستم‌عامل | فایل دانلود (Nightly) | فایل استارت آماده | پراکسی پیش‌فرض |
| --- | --- | --- | --- |
| **ویندوز (x86_64)** | `aether-windows-x86_64.zip` | [`start-windows.bat`](scripts/start/start-windows.bat) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **لینوکس (x86_64 glibc)** | `aether-linux-x86_64.tar.gz` | [`start-linux.sh`](scripts/start/start-linux.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **مک (Apple Silicon / Intel)** | `aether-macos-arm64.tar.gz` / `x86_64` | [`start-macos.sh`](scripts/start/start-macos.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **اندروید (Termux + SDK v2)** | `aether-android-arm64.tar.gz` / `armv7` / `x86_64` | [`start-android-termux.sh`](scripts/start/start-android-termux.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **روتر OpenWrt / Google WiFi (`musl`)** | `aether-linux-aarch64-musl.tar.gz` / `armv7-musl` / `x86_64-musl` | [`start-openwrt.sh`](scripts/start/start-openwrt.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |
| **داکر (Docker)** | بیلد از `Dockerfile` | [`start-docker.sh`](scripts/start/start-docker.sh) | SOCKS5 `127.0.0.1:1819` · HTTP `127.0.0.1:1820` |

### ۱. ویندوز (Windows)
1. فایل `aether-windows-x86_64.zip` را از [ریلیز `nightly`](https://github.com/TGIR0/Aether/releases/tag/nightly) دانلود و استخراج کنید.
2. روی `start-windows.bat` دوبار کلیک کنید (یا از ترمینال با فلگ دلخواه اجرا کنید، مثلاً `start-windows.bat --h2` یا `start-windows.bat doctor`).
3. پراکسی سیستم یا برنامه را روی `socks5h://127.0.0.1:1819` یا `http://127.0.0.1:1820` تنظیم کنید.

### ۲. لینوکس (Linux)
```bash
tar -xzf aether-linux-x86_64.tar.gz
chmod +x aether start-linux.sh
./start-linux.sh
```

### ۳. مک (macOS)
```bash
# برای مک‌های سری M از arm64 و برای اینتل از x86_64 استفاده کنید
tar -xzf aether-macos-arm64.tar.gz
chmod +x aether start-macos.sh
./start-macos.sh   # به‌صورت خودکار quarantine مک را پاک می‌کند
```

### ۴. اندروید (Termux)
```bash
tar -xzf aether-android-arm64.tar.gz
chmod +x aether start-android-termux.sh
./start-android-termux.sh
```
بسته اندروید علاوه بر باینری CLI، شامل کتابخانه `libaether.so` (با هم‌ترازی 16KB برای اندروید ۱۵+ و بدون وابستگی به `libc++_shared.so`) و هدر `include/aether.h` برای سازندگان اپ است. راهنما: [`Docs/SDK.md`](Docs/SDK.md).

### ۵. روتر OpenWrt (`musl` استاتیک)
معماری روتر را با `uname -m` چک کنید (`aarch64` یا `x86_64`؛ معماری MIPS پشتیبانی نمی‌شود):
```sh
tar -xzf aether-linux-aarch64-musl.tar.gz
mv aether /usr/bin/aether
chmod +x /usr/bin/aether start-openwrt.sh
./start-openwrt.sh
```
فایل `start-openwrt.sh` کاملاً سازگار با BusyBox/POSIX `sh` است، با پروفایل کم‌مصرف `ultralow` اجرا می‌شود، هویت WARP را در `/etc/aether` (حافظه دائمی) نگه می‌دارد و لاگ کم‌حجم را در `/tmp/aether.log` (رم) می‌نویسد تا به حافظه فلش روتر فشار نیاید. راهنمای سرویس بوت: [`Docs/OPENWRT.en.md`](Docs/OPENWRT.en.md).

### ۶. داکر (Docker)
```bash
./scripts/start/start-docker.sh
```
هویت WARP را در والیوم `aether-data:/data` ذخیره می‌کند و پورت‌ها را فقط روی `127.0.0.1` باز می‌کند.

### تست سالم بودن اتصال
```bash
curl -x socks5h://127.0.0.1:1819 https://www.cloudflare.com/cdn-cgi/trace
```
اگر خروجی `warp=on` و کد دیتاسنتر کلودفلر (مثل `colo=FRA`) نمایش داده شد، تونل سالم و فعال است.

---

## راهنمای یادگیری قابلیت‌های کلیدی اتر

### ۱. انتخاب خودکار ترابری (`--auto`) و استخر HTTP/2 (`--h2-pool`)
- **MASQUE روی HTTP/3 (QUIC):** کمترین پینگ، کنترل ازدحام `BBR2`، ارسال دسته‌ای UDP (`GSO`/`GRO`)، مهاجرت پورت بدون قطع شدن اتصال، و پشتیبانی از MTUهای تخریب‌شده.
- **MASQUE روی HTTP/2 (TCP) با استخر تونل (`--h2-pool 4`):** اگر روی اینترنت شما UDP/QUIC بسته باشد یا پکت‌لاس سنگین داشته باشد، `--auto` خودکار به HTTP/2 روی TCP می‌رود و ترافیک را بین چند تونل موازی پخش می‌کند تا هم مشکل Head-of-Line Blocking حذف شود و هم اگر DPI یکی از اتصال‌ها را RST کرد، بقیه اتصال‌ها بدون قطعی ادامه دهند.
- **تأیید واقعی عبور داده و Watchdog:** اتر صرفاً با پاسخ هندشیک، پراکسی را باز نمی‌کند؛ اول عبور واقعی پکت را تست می‌کند و حین کار هم با پروب دوره‌ای (`--health-probe-secs`) اگر تونل به بلک‌هول رفت، خودکار ری‌کانکت می‌کند.

### ۲. لایه ضد-DPI و استتار ترافیک
- **پروفایل‌های فینگرپرینت TLS مرورگر (`--tls-profile`):** شبیه‌سازی واقعی `chrome` (کروم ۱۵۴ با `X25519MLKEM768` پساکوانتومی)، `firefox`، `safari`، `semi-python` و `semi-go`.
- **ECH بدون نیاز به DNS:** پشتیبانی از RFC 9849 `retry_configs` و تکه‌سازی بایت-۱ همراه با مدیریت `HelloRetryRequest`.
- **دور زدن DPI روی TCP/H2:** پشتیبانی از `--tcp-oob` (بدون نیاز به روت)، `--tls-record-merge` و `--tls-0len`.
- **بازکننده STUN (`--opener`) در برابر نویز چندپروتکلی (`--noize`):**
  - `--opener auto` (پیش‌فرض اسکریپت‌ها): ارسال پکت WebRTC/ICE STUN نسخه `v2.5.0` + `quic-v2` و بازگشایی مجدد فلو پس از ۱۵ ثانیه سکوت (`KeptOpen`).
  - `--noize stealth|firewall|gfw|stun|0rtt|dtls|dns|ntp|ikev2`: پکت‌های فریب استاندارد RFC با طول و فاصله زمانی تصادفی (هم برای H3 و هم WireGuard).

### ۳. خروج با IP خارجی و زنجیره‌سازی
- **مهاجرت جغرافیایی (`--handshake-via DE` / `--oob-region`):** هندشیک اولیه از مسیر کمکی خارج انجام می‌شود تا کلودفلر IP خروجی خارجی اختصاص دهد، سپس ترافیک اصلی با سرعت کامل روی خط مستقیم خودتان منتقل می‌شود.
- **حالت‌های تونل‌در‌تونل و مکمل:** WireGuard کلاسیک (`--wg`)، وایرگارد روی MASQUE با خروج NAT64 (`--gool`)، وایرگارد دوگانه (`--gool-classic`)، MASQUE دوگانه (`--mim`)، و `--tor` / `--psiphon`.
- **قفل کردن روی کارت شبکه خاص (`--egress-iface`):** اگر هم‌زمان چند اینترنت دارید (مثلاً مودم + هات‌اسپات USB موبایل)، می‌توانید تمام خروجی اتر را بدون تغییر روتینگ سیستم روی یک کارت شبکه مشخص ببندید.

### ۴. ورودی‌ها، UDP/QUIC، TUN بومی، مسیریابی و عیب‌یابی
- **پراکسی یکپارچه:** SOCKS5 (با پشتیبانی کامل UDP Associate و `UoT` v1/v2 برای انتقال ترافیک UDP/QUIC) + HTTP CONNECT، همراه با `--proxy-auth` و `--allow-from`.
- **حالت TUN بومی (`--tun`):** پشتیبانی از WinTun ویندوز، `/dev/net/tun` لینوکس و `utun` مک، همراه با بازیابی خودکار روت پس از کرش (`--cleanup`) و جلوگیری از نشت IPv6 (`--tun-block-ipv6`).
- **عیب‌یاب سریع و پروفایلر DPI (`aether doctor --dpi`):** وضعیت ساعت سیستم، دسترس‌پذیری IPv4/IPv6، پیشوند NAT64، مسمومیت DNS، رفتار UDP/STUN/DTLS روی رنج‌های `.198`/`.199` و جریمه RST روی تکه‌سازی TCP را بررسی کرده و بهترین دستور اجرای مخصوص اینترنت شما را پیشنهاد می‌دهد.
- **لاگ‌گیری امن و تمیز:** لاگ چرخشی (`--log-file`) با سانسور خودکار کلیدها و IPها (`--log-redact safe|strict`) و حالت کاملاً در رم (`--ephemeral`).

---

## چند دستور کاربردی با اسکریپت‌های استارت

بدون نیاز به ویرایش اسکریپت‌ها می‌توانید هر تنظیمی را موقع اجرا تغییر دهید:

```bash
# اجبار به استفاده از HTTP/2 (مناسب وقتی اپراتور روی UDP پکت‌لاس سنگین دارد)
./start-linux.sh --h2

# اجبار به HTTP/3 با پروفایل نویز چندپروتکلی gfw
AETHER_OPENER=off AETHER_NOIZE=gfw ./start-linux.sh --h3

# اجرای تست سلامت شبکه و پورت‌ها
./start-linux.sh doctor

# بستن خروجی روی یک کارت شبکه مشخص (مثلاً اینترنت USB گوشی)
./start-linux.sh --egress-iface eth1

# فعال‌سازی تشخیص خودکار IPv6
AETHER_IP=auto ./start-linux.sh
```

---

## ساخت از سورس (Build)

پیش‌نیازها: آخرین نسخه پایدار Rust، کامپایلر C/C++، CMake، Ninja (و در ویندوز NASM؛ برای Tor/Psiphon نسخه Go 1.26+).

```bash
cd aether
cargo build --release --locked --bin aether
```

فایل خروجی: `aether/target/release/aether` (یا `aether.exe` در ویندوز).

## سازنده اصلی

پروژه اصلی Aether توسط **[CluvexStudio](https://github.com/CluvexStudio/Aether)** ساخته و نگهداری می‌شود و تغییرات این فورک به‌صورت منظم در قالب Pull Request به مخزن رسمی ارسال می‌گردند.
