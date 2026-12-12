#!/usr/bin/env python3
"""Generate a sanitized, bilingual nightly changelog and GitHub release body.

Safety guarantees:
- Strips local filesystem paths, personal emails, tokens, and non-public/non-Cloudflare IPs.
- Fails closed (non-zero exit) if any sensitive pattern survives sanitization.
- Idempotently prepends the versioned entry to CHANGELOG.nightly.md while preserving history.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import pathlib
import re
import subprocess
import sys

ALLOWED_IPV4_PREFIXES = ("162.159.", "1.1.1.", "1.0.0.", "127.0.0.", "0.0.0.")
PRIVATE_IPV6_NETS = (
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fc00::/7"),
)

SCRUB_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"[A-Za-z]:\\Users\\[^\s\"'`<>|]+"), "<redacted-path>"),
    (re.compile(r"/Users/[^/\s\"'`<>|]+/[^\s\"'`<>|]*"), "<redacted-path>"),
    (re.compile(r"/home/[^/\s\"'`<>|]+/[^\s\"'`<>|]*"), "<redacted-path>"),
    (
        re.compile(
            r"[\w.+-]+@(?!users\.noreply\.github\.com)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        ),
        "<redacted-email>",
    ),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "<redacted-token>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<redacted-token>"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"), "Bearer <redacted-token>"),
]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[A-Za-z0-9._-]+)?)(?![A-Za-z0-9:])"
)

LEAK_GATES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"[A-Za-z]:\\Users\\"), "Windows user path"),
    (re.compile(r"/Users/[^/\s]+/"), "macOS user path"),
    (re.compile(r"/home/[^/\s]+/"), "Linux user path"),
    (
        re.compile(
            r"[\w.+-]+@(?!users\.noreply\.github\.com)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        ),
        "email address",
    ),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub PAT"),
]

DEFAULT_HEADER = """# Aether Nightly Changelog

> [!NOTE]
> All entries below are sanitized for public open-source sharing (no personal paths, private endpoints, user IPs, device IDs, or ISP names). Nightly builds are experimental and may contain bugs.
"""


def sanitize_text(text: str) -> str:
    cleaned = text
    for pattern, repl in SCRUB_RULES:
        cleaned = pattern.sub(repl, cleaned)

    def _scrub_ip(match: re.Match[str]) -> str:
        ip = match.group(0)
        if ip.startswith(ALLOWED_IPV4_PREFIXES):
            return ip
        parts = ip.split(".")
        if all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return "<redacted-ip>"
        return ip

    cleaned = IPV4_RE.sub(_scrub_ip, cleaned)

    def _scrub_ipv6(match: re.Match[str]) -> str:
        raw = match.group(1)
        addr_part = raw.split("%", 1)[0]
        try:
            addr = ipaddress.IPv6Address(addr_part)
        except ValueError:
            return raw
        if any(addr in net for net in PRIVATE_IPV6_NETS):
            return "<redacted-ip>"
        return raw

    return IPV6_RE.sub(_scrub_ipv6, cleaned)


def assert_no_leaks(text: str, source: str) -> None:
    for pattern, label in LEAK_GATES:
        if pattern.search(text):
            raise SystemExit(
                f"ERROR: {source} appears to contain a sensitive {label}; aborting."
            )


def git_output(args: list[str]) -> str:
    res = subprocess.run(
        ["git", *args],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return res.stdout.strip() if res.returncode == 0 else ""


def find_previous_nightly_tag(current_tag: str) -> str:
    tags = git_output(["tag", "--list", "nightly-*", "--sort=-creatordate"]).splitlines()
    for tag in tags:
        t = tag.strip()
        if t and t != current_tag:
            return t
    return ""


def collect_commits(prev_tag: str, max_fallback: int = 12) -> list[tuple[str, str]]:
    rev_spec = f"{prev_tag}..HEAD" if prev_tag else f"-n {max_fallback}"
    cmd = ["log", "--no-merges", "--pretty=format:%h\t%s"]
    if prev_tag:
        cmd.append(rev_spec)
    else:
        cmd.extend(["-n", str(max_fallback), "HEAD"])
    raw = git_output(cmd)
    commits: list[tuple[str, str]] = []
    for line in raw.splitlines():
        if "\t" not in line:
            continue
        sha, subject = line.split("\t", 1)
        subject = subject.strip()
        if not subject:
            continue
        if "[skip ci]" in subject.lower() or subject.lower().startswith(
            "chore(changelog):"
        ):
            continue
        commits.append((sha.strip(), sanitize_text(subject)))
    return commits


def categorize_commits(
    commits: list[tuple[str, str]],
) -> dict[str, list[tuple[str, str]]]:
    buckets: dict[str, list[tuple[str, str]]] = {
        "Features": [],
        "Fixes": [],
        "Performance & Stability": [],
        "CI, Docs & Maintenance": [],
    }
    for sha, subj in commits:
        low = subj.lower()
        if re.match(r"^feat(?:\([^)]*\))?!?:", low):
            buckets["Features"].append((sha, subj))
        elif re.match(r"^fix(?:\([^)]*\))?!?:", low):
            buckets["Fixes"].append((sha, subj))
        elif re.match(r"^(?:perf|refactor)(?:\([^)]*\))?!?:", low):
            buckets["Performance & Stability"].append((sha, subj))
        else:
            buckets["CI, Docs & Maintenance"].append((sha, subj))
    return buckets


def format_section(
    tag: str,
    build_utc: str,
    prev_tag: str,
    commits: list[tuple[str, str]],
) -> str:
    lines: list[str] = [f"## {tag} ({build_utc})"]
    if prev_tag:
        lines.append(f"_Changes since `{prev_tag}` (sanitized automatic changelog):_")
    else:
        lines.append("_Sanitized automatic nightly snapshot:_")
    lines.append("")

    if not commits:
        lines.append("- Maintenance rebuild with no new user-facing commits.")
        lines.append("")
        lines.append("### خلاصه فارسی")
        lines.append("- بیلد خودکار مجدد (بدون کامیت جدید قابل نمایش).")
        return "\n".join(lines).strip()

    buckets = categorize_commits(commits)
    for title, items in buckets.items():
        if not items:
            continue
        lines.append(f"### {title}")
        for sha, subj in items:
            lines.append(f"- `{sha}` {subj}")
        lines.append("")

    feat_n = len(buckets["Features"])
    fix_n = len(buckets["Fixes"])
    perf_n = len(buckets["Performance & Stability"])
    other_n = len(buckets["CI, Docs & Maintenance"])
    lines.append(f"### خلاصه فارسی (`{tag}`)")
    lines.append(
        f"- مجموع تغییرات سانسورشده در این نسخه: **{len(commits)}** کامیت "
        f"(قابلیت جدید: {feat_n} · رفع باگ: {fix_n} · بهینه‌سازی: {perf_n} · مستندات/CI: {other_n})."
    )
    for sha, subj in commits[:5]:
        lines.append(f"- `{sha}`: {subj}")
    if len(commits) > 5:
        lines.append(f"- ... و {len(commits) - 5} تغییر دیگر در فهرست بالا.")
    return "\n".join(lines).strip()


def upsert_changelog(existing: str, tag: str, section: str) -> str:
    base = existing.strip() if existing.strip() else DEFAULT_HEADER.strip()
    first_h2 = re.search(r"^## ", base, flags=re.M)
    if first_h2:
        header = base[: first_h2.start()].rstrip()
        rest = base[first_h2.start() :].strip()
    else:
        header = base
        rest = ""

    # Remove an existing block for the exact same tag so re-runs stay idempotent.
    escaped = re.escape(tag)
    rest = re.sub(
        rf"^## {escaped}\b.*?(?=\n## |\Z)",
        "",
        rest,
        flags=re.M | re.S,
    ).strip()

    if rest:
        return f"{header}\n\n{section}\n\n{rest}\n"
    return f"{header}\n\n{section}\n"


def format_release_body(
    tag: str,
    is_rolling: bool,
    short_sha: str,
    full_sha: str,
    profile: str,
    targets: str,
    build_utc: str,
    section: str,
) -> str:
    tag_note = (
        f"`nightly` (rolling pre-release, tracks `{tag}`)"
        if is_rolling
        else f"`{tag}` (versioned nightly snapshot)"
    )
    return f"""> [!CAUTION]
> **EXPERIMENTAL NIGHTLY BUILD — CONTAINS BUGS / UNSTABLE**
>
> These binaries are automated development snapshots built directly from the latest working tree. **They WILL contain bugs, rough edges, and breaking changes.** Do **not** treat them as official stable releases. For audited upstream releases, use [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether/releases/latest).
>
> ---
>
> **هشدار — بیلد آزمایشی Nightly (دارای باگ و احتمال ناپایداری)**
>
> این فایل‌ها بیلدهای خودکار و آزمایشی از آخرین تغییرات در حال توسعه هستند و **ممکن است باگ، خطا یا ناپایداری داشته باشند**. فقط برای تست و آزمایش استفاده کنید و اگر باگ دیدید همراه با فایل لاگ (`logs/aether.log` با `log-redact=safe`) گزارش دهید.

## Build Metadata
- **Tag:** {tag_note}
- **Commit:** `{short_sha}` (`{full_sha}`)
- **Profile:** `{profile}` · **Targets in this run:** `{targets}`
- **Built at:** {build_utc}

## Changelog (Sanitized)

{section}

---

## Included Packages & Starter Scripts
Each platform archive already bundles its ready-to-run starter script (also attached individually below):

| Platform | Archive | Starter Script |
| --- | --- | --- |
| **Windows (x86_64)** | `aether-windows-x86_64.zip` (or raw `.exe`) | `start-windows.bat` |
| **Linux (x86_64 glibc)** | `aether-linux-x86_64.tar.gz` | `start-linux.sh` |
| **macOS (Apple Silicon / Intel)** | `aether-macos-arm64.tar.gz`, `aether-macos-x86_64.tar.gz` | `start-macos.sh` |
| **Android (Termux + C-ABI SDK v2)** | `aether-android-arm64.tar.gz`, `aether-android-armv7.tar.gz`, `aether-android-x86_64.tar.gz` | `start-android-termux.sh` |
| **OpenWrt / Static Linux (musl)** | `aether-linux-aarch64-musl.tar.gz`, `aether-linux-armv7-musl.tar.gz`, `aether-linux-x86_64-musl.tar.gz` | `start-openwrt.sh` |
| **Docker** | Build from repo `Dockerfile` | `start-docker.sh` |

Full history: [`CHANGELOG.nightly.md`](https://github.com/TGIR0/Aether/blob/main/CHANGELOG.nightly.md). Verify downloads against `SHA256SUMS.txt` before running.
"""


def run_self_test() -> None:
    dirty = (
        r"fix: test C:\Users\Alice\secret.txt /home/bob/key "
        "user@example.com 192.168.1.42 162.159.199.2 ghp_1234567890abcdefghij "
        "fe80::1234:abcd fd12:3456:789a::1 [FE80::beef%eth0]:443 2606:4700:103::1 std::fs::read"
    )
    clean = sanitize_text(dirty)
    assert "Alice" not in clean and "bob" not in clean
    assert "user@example.com" not in clean
    assert "192.168.1.42" not in clean
    assert "162.159.199.2" in clean
    assert "fe80::1234:abcd" not in clean and "fd12:3456:789a::1" not in clean
    assert "FE80::beef%eth0" not in clean
    assert "2606:4700:103::1" in clean and "std::fs::read" in clean
    assert "ghp_" not in clean
    assert_no_leaks(clean, "self-test")

    sec = format_section(
        "nightly-2026.12.12-abc1234",
        "2026-12-12 12:00:00 UTC",
        "nightly-2026.12.11-def5678",
        [
            ("abc1234", "feat(doctor): add --dpi profiler"),
            ("def5678", "fix(quic): drop harmful session ticket cache"),
        ],
    )
    updated1 = upsert_changelog(DEFAULT_HEADER, "nightly-2026.12.12-abc1234", sec)
    updated2 = upsert_changelog(updated1, "nightly-2026.12.12-abc1234", sec)
    assert updated1 == updated2, "upsert_changelog must be idempotent"
    assert updated1.count("## nightly-2026.12.12-abc1234") == 1
    assert "خلاصه فارسی" in updated1
    assert_no_leaks(updated1, "self-test-changelog")
    print("generate_nightly_changelog.py self-test: OK")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--changelog", default="CHANGELOG.nightly.md")
    parser.add_argument("--versioned-body-out", default="release-body-versioned.md")
    parser.add_argument("--rolling-body-out", default="release-body-rolling.md")
    parser.add_argument("--tag-out", default="release-tag.txt")
    parser.add_argument("--sha", default="")
    parser.add_argument("--profile", default="fast")
    parser.add_argument("--targets", default="all")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return 0

    now = dt.datetime.now(dt.timezone.utc)
    build_utc = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    full_sha = args.sha.strip() or git_output(["rev-parse", "HEAD"])
    short_sha = full_sha[:7] if full_sha else "unknown"
    tag = f"nightly-{now.strftime('%Y.%m.%d')}-{short_sha}"

    prev_tag = find_previous_nightly_tag(tag)
    commits = collect_commits(prev_tag)
    section = format_section(tag, build_utc, prev_tag, commits)

    changelog_path = pathlib.Path(args.changelog)
    existing = (
        changelog_path.read_text(encoding="utf-8") if changelog_path.exists() else ""
    )
    updated = upsert_changelog(existing, tag, section)
    assert_no_leaks(updated, str(changelog_path))
    changelog_path.write_text(updated, encoding="utf-8", newline="\n")

    versioned_body = format_release_body(
        tag, False, short_sha, full_sha, args.profile, args.targets, build_utc, section
    )
    rolling_body = format_release_body(
        tag, True, short_sha, full_sha, args.profile, args.targets, build_utc, section
    )
    assert_no_leaks(versioned_body, "versioned release body")
    assert_no_leaks(rolling_body, "rolling release body")

    pathlib.Path(args.versioned_body_out).write_text(
        versioned_body, encoding="utf-8", newline="\n"
    )
    pathlib.Path(args.rolling_body_out).write_text(
        rolling_body, encoding="utf-8", newline="\n"
    )
    pathlib.Path(args.tag_out).write_text(tag + "\n", encoding="utf-8", newline="\n")
    print(f"Generated sanitized changelog and release notes for {tag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
