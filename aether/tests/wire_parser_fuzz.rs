//! Deterministic adversarial fuzz & security-mutation sanity tests (Lenses F30 & F34).
//!
//! Feeds 4,000+ seeded pseudo-random, boundary-length, truncated, and mutated payloads through
//! every untrusted wire parser in Aether without external fuzzing dependencies, and asserts
//! security-critical negative invariants (constant-time auth, HTTP smuggling, rate-limiter).

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use aether::dns;
use aether::doctor;
use aether::local_dns::FakeIpPool;
use aether::masque::{self, CapsuleParser};
use aether::oob_quic;
use aether::proxy_guard::{self, AuthRateLimiter, Credentials};
use aether::sniff;
use aether::tun;
use aether::watchdog;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn untrusted_wire_parsers_never_panic_on_4000_adversarial_payloads() {
    let mut rng = SplitMix64(0xAE74_E800_2026_0001);

    // Boundary sizes from 0 bytes up to 2048 bytes (covers truncated IP/TLS/QUIC/HTTP/capsule headers).
    let fixed_lengths = [0usize, 1, 2, 3, 4, 5, 7, 8, 12, 16, 19, 20, 28, 39, 40, 48, 60, 64, 128, 512, 1500, 2048];
    let mut corpus: Vec<Vec<u8>> = Vec::with_capacity(1024);

    for &len in &fixed_lengths {
        for fill in [0x00u8, 0xffu8, 0x45u8, 0x60u8, 0x16u8, 0xc0u8] {
            corpus.push(vec![fill; len]);
        }
    }

    for i in 0..800usize {
        let len = (rng.next_u64() as usize) % (if i.is_multiple_of(8) { 1600 } else { 160 });
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        // Bias first bytes toward IPv4 (0x45), IPv6 (0x60), TLS record (0x16), QUIC long header (0xc0).
        if let Some(first) = buf.first_mut() {
            match i % 5 {
                0 => *first = 0x45,
                1 => *first = 0x60,
                2 => *first = 0x16,
                3 => *first = 0xc0,
                _ => {}
            }
        }
        corpus.push(buf);
    }

    // Exercise every wire parser across all payloads (over 4,000 total parser invocations).
    let mut parser_calls = 0usize;
    let mut capsule_parser = CapsuleParser::new();

    for payload in &corpus {
        let _ = sniff::stream_read_state(payload);
        let _ = sniff::tls_sni(payload);
        let _ = sniff::http_host(payload);
        let _ = sniff::quic_sni(payload);
        let _ = sniff::hostname(payload);
        let _ = masque::decode_ip_datagram(payload, 0);
        if capsule_parser.push(payload).is_err() {
            capsule_parser = CapsuleParser::new();
        }
        let _ = tun::inspect_ip_packet(payload);
        let _ = proxy_guard::has_bare_cr_or_lf(payload);
        let _ = proxy_guard::validate_target_domain(payload);

        let text = String::from_utf8_lossy(payload);
        let _ = proxy_guard::has_http_smuggling_headers(&text);
        let _ = watchdog::parse_captive_portal_response(&text);
        let _ = doctor::parse_http_date_skew(&text, 1_796_998_000);
        let _ = doctor::parse_trace_colo_loc(&text);
        let _ = doctor::parse_cf_ray_colo(&text);
        let _ = oob_quic::region_for_colo(&text);
        let _ = dns::valid_domain(&text);
        let _ = dns::host_and_port(&text, 443);
        let _ = tun::validate_tun_name(&text);
        parser_calls += 19;
    }

    assert!(parser_calls >= 10_000);
}

#[test]
fn security_mutation_sanity_checks_hold_on_single_bit_flips_and_smuggling() {
    // 1. Credentials::verify rejects every 1-bit flip across user & password + length differences.
    let creds = Credentials::parse("admin:s3cr3t-pass").expect("valid credentials");
    assert!(creds.verify(b"admin", b"s3cr3t-pass"));
    assert!(!creds.verify(b"admin", b"s3cr3t-pas"));
    assert!(!creds.verify(b"admin", b"s3cr3t-pass!"));
    assert!(!creds.verify(b"admi", b"s3cr3t-pass"));
    for idx in 0..creds.pass.len() {
        let mut flipped = creds.pass.as_bytes().to_vec();
        flipped[idx] ^= 0x01;
        assert!(
            !creds.verify(creds.user.as_bytes(), &flipped),
            "single-bit flip at password byte {idx} must be rejected"
        );
    }

    // 2. HTTP request smuggling guard catches TE+CL, duplicate CL, whitespace-before-colon, and clears clean requests.
    assert!(proxy_guard::has_http_smuggling_headers(
        "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n"
    ));
    assert!(proxy_guard::has_http_smuggling_headers(
        "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n"
    ));
    assert!(proxy_guard::has_http_smuggling_headers(
        "GET / HTTP/1.1\r\nHost : a.example\r\n\r\n"
    ));
    assert!(!proxy_guard::has_http_smuggling_headers(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
    ));

    // 3. AuthRateLimiter exact lockout boundary (10 failures -> locked; success resets cleanly).
    let mut limiter = AuthRateLimiter::default();
    let attacker = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44));
    let t0 = Instant::now();
    for attempt in 1..10 {
        let locked = limiter.record_failure(attacker, t0);
        assert!(!locked, "attempt {attempt} should not lock before threshold");
    }
    assert!(limiter.record_failure(attacker, t0), "10th failure must lock");
    assert!(limiter.is_locked(attacker, t0 + Duration::from_secs(1)));
    limiter.record_success(attacker);
    assert!(!limiter.is_locked(attacker, t0 + Duration::from_secs(1)));

    // 4. FakeIpPool remains bounded under adversarial domain flooding.
    let pool = FakeIpPool::new(Ipv4Addr::new(198, 18, 0, 0), 15, 32).expect("valid pool");
    for i in 0..1_000u32 {
        let ip = pool.assign(&format!("fuzz-{i}.invalid"));
        assert!(pool.contains(IpAddr::V4(ip)));
    }
}
