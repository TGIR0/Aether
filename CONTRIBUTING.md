# Contributing to Aether

## Repository Layout

- `aether/src/`: Core Rust library (`libaether`) and CLI (`aether`).
  - Transports: `quic.rs`, `masque.rs`, `masque_h2.rs`, `h2_pool.rs`, `oob_quic.rs`, `wireguard.rs`, `modes/`
  - Anti-DPI & TLS: `noize.rs`, `aethernoize.rs`, `fragment.rs`, `tls.rs`, `ech.rs`, `sni.rs`, `sniff.rs`
  - Network stack & OS integration: `netstack.rs`, `tun.rs`, `egress.rs`, `socks.rs`, `local_dns.rs`, `dns.rs`, `resolver.rs`, `routing.rs`, `proxy_guard.rs`
  - Operations & SDK: `cli.rs`, `schema.rs`, `control.rs`, `context.rs`, `ffi.rs`, `sysprofile.rs`, `watchdog.rs`, `doctor.rs`, `carrier.rs`
- `aether/tests/`: Integration and combinatorial stress suites (`combinatorial_matrix.rs`).
- `aether/include/aether.h`: Canonical C-ABI header (SDK v2).
- `aether/examples/`: Ready-to-use templates for Android (JNI/Kotlin), iOS (`NEPacketTunnelProvider`), Windows (C99), Linux (`systemd`), macOS (`pf`), and OpenWrt (`procd` + `nftables`).
- `quiche/`: Patched `quiche` dependency used for BoringSSL fingerprint and QUIC transport control.

## Verification Gates

Before opening a pull request, every change must pass on Linux, Windows, and macOS:

```bash
cd aether
cargo clippy --all-targets -- -D warnings -D clippy::await_holding_lock
cargo test --lib
cargo test --tests
```

If modifying `aether/include/aether.h` or `aether/src/ffi.rs`, compile the C examples strictly:

```bash
cc -std=c99 -Wall -Wextra -Werror -Iaether/include -fsyntax-only aether/examples/sdk_smoke.c
```

## Guidelines

1. Keep changes minimal, modular, and scoped to one problem per PR.
2. Add unit or integration tests for new logic, edge cases, and regressions.
3. Never commit personal credentials, identity files (`aether*.toml`), local build artifacts, or ISP/personal metadata.
4. Keep documentation (`Docs/DOCS.{en,fa}.md`, `Docs/SDK.md`, `--help`) aligned with CLI flags and schema v2 fields.
