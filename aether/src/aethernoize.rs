use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::{Rng, RngExt};
use ring::{aead, hkdf};
use tokio::net::UdpSocket;

/// WireGuard message lengths that must never be imitated by auxiliary padding packets.
const WG_SIGNATURE_LENS: [usize; 4] = [32, 64, 92, 148];

/// RFC-compliant UDP decoy protocol emitted before WireGuard Handshake Initiation / Rekey
/// and matched during idle keepalive intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyProtocol {
    Off,
    /// Complete RFC 7296 IKE_SA_INIT with DH Group 31 (X25519, 32B KE) + NAT-D.
    IkeV2X25519,
    /// Complete RFC 7296 IKE_SA_INIT with DH Group 14 (2048-bit MODP, 256B KE) + NAT-D.
    IkeV2Group14,
    /// RFC 6347 DTLS 1.2 WebRTC ClientHello (`16 fe fd`) with `use_srtp`.
    Dtls12,
    /// RFC 9000/9001 QUIC v1 Initial (1200B) carrying an AEAD-protected TLS 1.3 ClientHello + SNI.
    QuicInitial,
    /// RFC 5389/8489 STUN Binding Request with magic cookie and CRC-32 FINGERPRINT.
    Stun,
    /// RFC 1035 DNS A query with EDNS0 OPT record.
    Dns,
    /// RFC 5905 NTPv4 48-byte client request.
    Ntp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AetherNoizeConfig {
    pub protocol: DecoyProtocol,
    pub pre_pad_count: usize,
    pub jc_after_hs: usize,
    pub pad_min: usize,
    pub pad_max: usize,
    pub delay_min_ms: u64,
    pub delay_max_ms: u64,
    pub keepalive_decoy: bool,
}

impl AetherNoizeConfig {
    pub fn off() -> Self {
        Self {
            protocol: DecoyProtocol::Off,
            pre_pad_count: 0,
            jc_after_hs: 0,
            pad_min: 0,
            pad_max: 0,
            delay_min_ms: 0,
            delay_max_ms: 0,
            keepalive_decoy: false,
        }
    }

    /// Minimal RFC 7296 IKEv2 (X25519) opener + 4 safe non-WG pads without keepalive decoy.
    pub fn light() -> Self {
        Self {
            protocol: DecoyProtocol::IkeV2X25519,
            pre_pad_count: 4,
            jc_after_hs: 0,
            pad_min: 48,
            pad_max: 190,
            delay_min_ms: 4,
            delay_max_ms: 9,
            keepalive_decoy: false,
        }
    }

    /// Default anti-DPI profile: complete RFC 7296 IKE_SA_INIT (X25519 + NAT-D) followed by 7
    /// safe non-WG padding packets (8 packets total before WireGuard Type 1, clearing typical
    /// first-N-packet stateful DPI windows) with jittered delay and RFC 3948 NAT-keepalive.
    pub fn ikev2() -> Self {
        Self {
            protocol: DecoyProtocol::IkeV2X25519,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    pub fn firewall() -> Self {
        Self::ikev2()
    }

    pub fn balanced() -> Self {
        Self::ikev2()
    }

    /// Heavier RFC 7296 IKE_SA_INIT (DH Group 14, 256B KE) + 9 safe non-WG padding packets.
    pub fn aggressive() -> Self {
        Self {
            protocol: DecoyProtocol::IkeV2Group14,
            pre_pad_count: 9,
            jc_after_hs: 2,
            pad_min: 72,
            pad_max: 340,
            delay_min_ms: 10,
            delay_max_ms: 18,
            keepalive_decoy: true,
        }
    }

    /// RFC 6347 DTLS 1.2 WebRTC ClientHello (`16 fe fd`) + 7 safe pads and RTCP keepalive decoy.
    pub fn dtls() -> Self {
        Self {
            protocol: DecoyProtocol::Dtls12,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    pub fn gfw() -> Self {
        Self::dtls()
    }

    /// RFC 9000/9001 QUIC v1 Initial (1200B) with AEAD-protected TLS 1.3 ClientHello + SNI + 7 pads.
    pub fn quic() -> Self {
        Self {
            protocol: DecoyProtocol::QuicInitial,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    /// RFC 5389/8489 STUN Binding Request with CRC-32 FINGERPRINT + 7 pads + STUN Indication keepalive.
    pub fn stun() -> Self {
        Self {
            protocol: DecoyProtocol::Stun,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    /// RFC 1035 DNS A query with EDNS0 OPT record + 7 safe pads.
    pub fn dns() -> Self {
        Self {
            protocol: DecoyProtocol::Dns,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    /// RFC 5905 NTPv4 48-byte client request + 7 safe pads.
    pub fn ntp() -> Self {
        Self {
            protocol: DecoyProtocol::Ntp,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.protocol != DecoyProtocol::Off
    }
}

pub fn from_profile(name: &str) -> AetherNoizeConfig {
    match name.trim().to_ascii_lowercase().as_str() {
        "off" | "none" => AetherNoizeConfig::off(),
        "light" => AetherNoizeConfig::light(),
        "ikev2" | "firewall" | "balanced" => AetherNoizeConfig::ikev2(),
        "aggressive" | "heavy" | "ikev2-grp14" => AetherNoizeConfig::aggressive(),
        "dtls" | "gfw" | "webrtc" => AetherNoizeConfig::dtls(),
        "quic" | "h3" => AetherNoizeConfig::quic(),
        "stun" => AetherNoizeConfig::stun(),
        "dns" => AetherNoizeConfig::dns(),
        "ntp" => AetherNoizeConfig::ntp(),
        _ => AetherNoizeConfig::firewall(),
    }
}

/// Complete RFC 7296 IKE_SA_INIT: HDR (28B) -> SAi1 (33) -> KEi (34) -> Ni (40) -> Notify NAT-D (41).
/// Uses AEAD proposal (ENCR_AES_GCM_16 256-bit, PRF_HMAC_SHA2_256, DH group; no INTEG per RFC 7296 §3.3).
fn build_ikev2_init(dh_group: u16, ke_bytes: usize) -> Vec<u8> {
    let mut initiator_spi = [0u8; 8];
    rand::rng().fill_bytes(&mut initiator_spi);
    let dh_be = dh_group.to_be_bytes();

    let sa_body: [u8; 36] = [
        0x00, 0x00, 0x00, 0x24, 0x01, 0x01, 0x00, 0x03, // Last=0, Len=36, Prop#1, IKE, SPI=0, 3 transforms
        0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x14, 0x80, 0x0e, 0x01, 0x00, // ENCR_AES_GCM_16 256-bit
        0x03, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x05, // PRF_HMAC_SHA2_256
        0x00, 0x00, 0x00, 0x08, 0x04, 0x00, dh_be[0], dh_be[1], // DH Group
    ];
    let mut ke_data = vec![0u8; ke_bytes];
    rand::rng().fill_bytes(&mut ke_data);
    let mut nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut nonce);
    let mut nat_hash = [0u8; 20];
    rand::rng().fill_bytes(&mut nat_hash);

    let sa_len = (4 + sa_body.len()) as u16;
    let ke_len = (8 + ke_data.len()) as u16;
    let ni_len = (4 + nonce.len()) as u16;
    let nat_len = (8 + nat_hash.len()) as u16;
    let total_length = 28u32 + sa_len as u32 + ke_len as u32 + ni_len as u32 + nat_len as u32;

    let mut pkt = Vec::with_capacity(total_length as usize);
    // IKE Header (28B): Next=33 (SA), Version=2.0, Exchange=34 (IKE_SA_INIT), Flags=0x08 (Initiator)
    pkt.extend_from_slice(&initiator_spi);
    pkt.extend_from_slice(&[0u8; 8]);
    pkt.extend_from_slice(&[33, 0x20, 34, 0x08, 0, 0, 0, 0]);
    pkt.extend_from_slice(&total_length.to_be_bytes());
    // SA payload (next=34 KE)
    pkt.extend_from_slice(&[34, 0x00]);
    pkt.extend_from_slice(&sa_len.to_be_bytes());
    pkt.extend_from_slice(&sa_body);
    // KE payload (next=40 Nonce)
    pkt.extend_from_slice(&[40, 0x00]);
    pkt.extend_from_slice(&ke_len.to_be_bytes());
    pkt.extend_from_slice(&dh_be);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&ke_data);
    // Nonce payload (next=41 Notify)
    pkt.extend_from_slice(&[41, 0x00]);
    pkt.extend_from_slice(&ni_len.to_be_bytes());
    pkt.extend_from_slice(&nonce);
    // Notify NAT_DETECTION_SOURCE_IP (type 16388 = 0x4004, next=0)
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&nat_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x40, 0x04]);
    pkt.extend_from_slice(&nat_hash);
    pkt
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// RFC 5389/8489 STUN Binding Request with SOFTWARE and valid CRC-32 FINGERPRINT attributes.
fn build_stun_binding_request() -> Vec<u8> {
    let mut txid = [0u8; 12];
    rand::rng().fill_bytes(&mut txid);
    let mut pkt = Vec::with_capacity(40);
    pkt.extend_from_slice(&[0x00, 0x01]); // Binding Request
    pkt.extend_from_slice(&20u16.to_be_bytes()); // Attributes length (12B SOFTWARE + 8B FINGERPRINT)
    pkt.extend_from_slice(&0x2112_a442u32.to_be_bytes()); // Magic cookie
    pkt.extend_from_slice(&txid);
    pkt.extend_from_slice(&[0x80, 0x22, 0x00, 0x08]); // SOFTWARE (len 8)
    pkt.extend_from_slice(b"WebRTC/1");
    let fp = crc32_ieee(&pkt) ^ 0x5354_554e;
    pkt.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]); // FINGERPRINT (len 4)
    pkt.extend_from_slice(&fp.to_be_bytes());
    pkt
}

/// RFC 5389 STUN Binding Indication (20B) used by WebRTC/ICE for NAT keepalive.
fn build_stun_binding_indication() -> Vec<u8> {
    let mut txid = [0u8; 12];
    rand::rng().fill_bytes(&mut txid);
    let mut pkt = Vec::with_capacity(20);
    pkt.extend_from_slice(&[0x00, 0x11, 0x00, 0x00]); // Binding Indication, length 0
    pkt.extend_from_slice(&0x2112_a442u32.to_be_bytes());
    pkt.extend_from_slice(&txid);
    pkt
}

/// RFC 6347 DTLS 1.2 WebRTC ClientHello (`16 fe fd`) with `use_srtp` extension.
fn build_dtls12_client_hello() -> Vec<u8> {
    let mut random = [0u8; 32];
    rand::rng().fill_bytes(&mut random);

    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&[0xfe, 0xfd]); // DTLS 1.2
    body.extend_from_slice(&random);
    body.push(0); // session_id_len
    body.push(0); // cookie_len
    let ciphers: [u16; 4] = [0xc02b, 0xc02f, 0xcca9, 0xcca8];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    let exts: &[u8] = &[
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17, // supported_groups: x25519, p256
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats: uncompressed
        0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x07, 0x00, // use_srtp: AEAD_AES_128_GCM
        0x00, 0x17, 0x00, 0x00, // extended_master_secret
    ];
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(exts);

    let bl = body.len() as u32;
    let mut hs = Vec::with_capacity(12 + body.len());
    hs.push(0x01); // ClientHello
    hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    hs.extend_from_slice(&[0x00, 0x00]); // message_seq = 0
    hs.extend_from_slice(&[0x00, 0x00, 0x00]); // fragment_offset = 0
    hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(13 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&[0xfe, 0xfd]); // DTLS 1.2
    rec.extend_from_slice(&[0x00, 0x00]); // epoch 0
    rec.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // seq 0
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// RFC 3550 short RTCP Receiver Report (28B) matching a DTLS/WebRTC session keepalive.
fn build_rtcp_keepalive() -> Vec<u8> {
    let mut pkt = vec![0u8; 28];
    pkt[0] = 0x80; // V=2, P=0, RC=0
    pkt[1] = 201; // PT=201 (RTCP Receiver Report)
    pkt[2..4].copy_from_slice(&6u16.to_be_bytes()); // length in 32-bit words minus 1 (7 words = 28B)
    rand::rng().fill_bytes(&mut pkt[4..]);
    pkt
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let mut out = vec![0u8; len];
    let info_ref: [&[u8]; 1] = [&info];
    prk.expand(&info_ref, Len(len))
        .expect("fixed HKDF-Expand-Label length")
        .fill(&mut out)
        .expect("HKDF output fill");
    out
}

/// RFC 9000/9001 QUIC v1 Initial packet (1200B) carrying an AEAD-protected TLS 1.3 ClientHello
/// with Header Protection applied.
fn build_quic_v1_initial(sni: &str) -> Vec<u8> {
    const QUIC_V1_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    rand::rng().fill_bytes(&mut dcid);
    rand::rng().fill_bytes(&mut scid);

    let mut ch_body = Vec::with_capacity(128);
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
    let mut random = [0u8; 32];
    rand::rng().fill_bytes(&mut random);
    ch_body.extend_from_slice(&random);
    ch_body.push(0); // legacy_session_id_len
    ch_body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression: null

    let mut exts = Vec::with_capacity(64);
    let sb = sni.as_bytes();
    exts.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI
    exts.extend_from_slice(&((sb.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((sb.len() + 3) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sb.len() as u16).to_be_bytes());
    exts.extend_from_slice(sb);
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions: TLS 1.3
    exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']); // ALPN: h3
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let cl = ch_body.len() as u32;
    let mut tls_hs = Vec::with_capacity(4 + ch_body.len());
    tls_hs.push(0x01); // ClientHello
    tls_hs.extend_from_slice(&[(cl >> 16) as u8, (cl >> 8) as u8, cl as u8]);
    tls_hs.extend_from_slice(&ch_body);

    let mut plaintext = Vec::with_capacity(1160);
    plaintext.push(0x06); // CRYPTO frame
    plaintext.push(0x00); // offset 0
    plaintext.extend_from_slice(&((tls_hs.len() as u16) | 0x4000).to_be_bytes());
    plaintext.extend_from_slice(&tls_hs);

    let hdr_before_pn_len = 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2;
    let pn_len = 2usize;
    let tag_len = 16usize;
    plaintext.resize(1200 - hdr_before_pn_len - pn_len - tag_len, 0x00);

    let quic_len = (pn_len + plaintext.len() + tag_len) as u16;
    let mut hdr = Vec::with_capacity(hdr_before_pn_len + pn_len);
    hdr.push(0xc1); // Long Header, Initial, 2-byte PN
    hdr.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(&dcid);
    hdr.push(scid.len() as u8);
    hdr.extend_from_slice(&scid);
    hdr.push(0x00); // token length 0
    hdr.extend_from_slice(&(quic_len | 0x4000).to_be_bytes());
    let pn_offset = hdr.len();
    hdr.extend_from_slice(&[0x00, 0x00]); // packet number 0

    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &QUIC_V1_SALT);
    let initial_secret = salt.extract(&dcid);
    let client_in = hkdf_expand_label(&initial_secret, b"client in", 32);
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_in);
    let key_bytes = hkdf_expand_label(&client_prk, b"quic key", 16);
    let iv_bytes = hkdf_expand_label(&client_prk, b"quic iv", 12);
    let hp_bytes = hkdf_expand_label(&client_prk, b"quic hp", 16);

    let key =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key_bytes).expect("key"));
    let nonce = aead::Nonce::try_assume_unique_for_key(&iv_bytes).expect("12B nonce");
    let mut ct = plaintext;
    key.seal_in_place_append_tag(nonce, aead::Aad::from(&hdr), &mut ct)
        .expect("QUIC Initial seal");

    let mut pkt = hdr;
    pkt.extend_from_slice(&ct);

    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp_bytes)
        .expect("QUIC HP key");
    let sample_start = pn_offset + 4;
    let mask = hp_key
        .new_mask(&pkt[sample_start..sample_start + 16])
        .expect("16B HP sample");
    pkt[0] ^= mask[0] & 0x0f;
    pkt[pn_offset] ^= mask[1];
    pkt[pn_offset + 1] ^= mask[2];
    pkt
}

/// RFC 1035 DNS A query with EDNS0 OPT record.
fn build_dns_query() -> Vec<u8> {
    let txid: u16 = rand::random();
    let mut q = Vec::with_capacity(48);
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
    q.extend_from_slice(&[
        3, b'w', b'w', b'w', 10, b'c', b'l', b'o', b'u', b'd', b'f', b'l', b'a', b'r', b'e', 3,
        b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01, // EDNS0 OPT (4096 UDP payload)
        0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    q
}

/// RFC 5905 NTPv4 48-byte client request.
fn build_ntp_v4_request() -> Vec<u8> {
    let mut pkt = vec![0u8; 48];
    pkt[0] = 0x23; // LI=0, VN=4, Mode=3 (Client)
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        + 2_208_988_800;
    pkt[40..44].copy_from_slice(&(secs as u32).to_be_bytes());
    let frac: u32 = rand::random();
    pkt[44..48].copy_from_slice(&frac.to_be_bytes());
    pkt
}

/// Generates a non-WireGuard padding packet whose first byte is outside `1..=4` and whose length
/// never collides with WireGuard control/keepalive lengths (32, 64, 92, 148).
fn safe_pad_packet(min_size: usize, max_size: usize) -> Vec<u8> {
    let lo = min_size.max(24);
    let hi = max_size.max(lo);
    let mut size = if hi == lo {
        lo
    } else {
        rand::rng().random_range(lo..=hi)
    };
    if WG_SIGNATURE_LENS.contains(&size) {
        size += 5;
    }
    let mut buf = vec![0u8; size];
    rand::rng().fill_bytes(&mut buf);
    if (1..=4).contains(&buf[0]) {
        buf[0] = buf[0].wrapping_add(0x40);
    }
    buf
}

fn build_opener_packet(protocol: DecoyProtocol) -> Option<Vec<u8>> {
    match protocol {
        DecoyProtocol::Off => None,
        DecoyProtocol::IkeV2X25519 => Some(build_ikev2_init(31, 32)),
        DecoyProtocol::IkeV2Group14 => Some(build_ikev2_init(14, 256)),
        DecoyProtocol::Dtls12 => Some(build_dtls12_client_hello()),
        DecoyProtocol::QuicInitial => Some(build_quic_v1_initial("www.cloudflare.com")),
        DecoyProtocol::Stun => Some(build_stun_binding_request()),
        DecoyProtocol::Dns => Some(build_dns_query()),
        DecoyProtocol::Ntp => Some(build_ntp_v4_request()),
    }
}

fn build_keepalive_decoy(protocol: DecoyProtocol) -> Option<Vec<u8>> {
    match protocol {
        DecoyProtocol::Off => None,
        // RFC 3948 §2.3 IPsec/IKEv2 NAT-Keepalive packet (single 0xff octet).
        DecoyProtocol::IkeV2X25519 | DecoyProtocol::IkeV2Group14 => Some(vec![0xff]),
        DecoyProtocol::Dtls12 => Some(build_rtcp_keepalive()),
        DecoyProtocol::QuicInitial => {
            let mut p = safe_pad_packet(44, 60);
            p[0] = 0x40 | (p[0] & 0x3f); // QUIC Short Header (fixed bit = 1)
            Some(p)
        }
        DecoyProtocol::Stun => Some(build_stun_binding_indication()),
        DecoyProtocol::Dns => Some(build_dns_query()),
        DecoyProtocol::Ntp => Some(build_ntp_v4_request()),
    }
}

async fn sleep_jitter(min_ms: u64, max_ms: u64) {
    let hi = max_ms.max(min_ms);
    if hi == 0 {
        return;
    }
    let ms = if hi == min_ms {
        min_ms
    } else {
        rand::rng().random_range(min_ms..=hi)
    };
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

async fn send_connected(sock: &UdpSocket, pkt: &[u8]) {
    let _ = sock.send(pkt).await;
}

pub async fn apply_obfuscation(sock: &UdpSocket, _peer: SocketAddr, cfg: &AetherNoizeConfig) {
    if !cfg.is_enabled() {
        return;
    }

    if let Some(opener) = build_opener_packet(cfg.protocol) {
        send_connected(sock, &opener).await;
    }

    for _ in 0..cfg.pre_pad_count {
        sleep_jitter(1, 3).await;
        let pad = safe_pad_packet(cfg.pad_min, cfg.pad_max);
        send_connected(sock, &pad).await;
    }

    sleep_jitter(cfg.delay_min_ms, cfg.delay_max_ms).await;
}

pub async fn send_post_handshake_junk(
    sock: &UdpSocket,
    _peer: SocketAddr,
    cfg: &AetherNoizeConfig,
) {
    if !cfg.is_enabled() || cfg.jc_after_hs == 0 {
        return;
    }
    for _ in 0..cfg.jc_after_hs {
        sleep_jitter(2, 6).await;
        let pad = safe_pad_packet(cfg.pad_min, cfg.pad_max);
        send_connected(sock, &pad).await;
    }
}

pub async fn send_keepalive_junk(sock: &UdpSocket, cfg: &AetherNoizeConfig) {
    if !cfg.is_enabled() || !cfg.keepalive_decoy {
        return;
    }
    if let Some(pkt) = build_keepalive_decoy(cfg.protocol) {
        send_connected(sock, &pkt).await;
        sleep_jitter(2, 9).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_resolve_to_distinct_rfc_protocols() {
        assert!(!from_profile("off").is_enabled());
        assert_eq!(from_profile("firewall").protocol, DecoyProtocol::IkeV2X25519);
        assert_eq!(from_profile("ikev2").protocol, DecoyProtocol::IkeV2X25519);
        assert_eq!(from_profile("balanced").protocol, DecoyProtocol::IkeV2X25519);
        assert_eq!(from_profile("light").protocol, DecoyProtocol::IkeV2X25519);
        assert!(!from_profile("light").keepalive_decoy);
        assert_eq!(from_profile("aggressive").protocol, DecoyProtocol::IkeV2Group14);
        assert_eq!(from_profile("  GFW  ").protocol, DecoyProtocol::Dtls12);
        assert_eq!(from_profile("dtls").protocol, DecoyProtocol::Dtls12);
        assert_eq!(from_profile("quic").protocol, DecoyProtocol::QuicInitial);
        assert_eq!(from_profile("stun").protocol, DecoyProtocol::Stun);
        assert_eq!(from_profile("dns").protocol, DecoyProtocol::Dns);
        assert_eq!(from_profile("ntp").protocol, DecoyProtocol::Ntp);
    }

    #[test]
    fn ikev2_builder_produces_complete_rfc7296_sa_ke_nonce_natd() {
        for (dh_group, ke_bytes) in [(31u16, 32usize), (14u16, 256usize)] {
            let pkt = build_ikev2_init(dh_group, ke_bytes);
            assert_eq!(&pkt[8..16], &[0u8; 8], "responder SPI must be zero");
            assert_eq!(pkt[16], 33, "next payload must be SA (33)");
            assert_eq!(pkt[17], 0x20, "version must be IKEv2 (2.0)");
            assert_eq!(pkt[18], 34, "exchange must be IKE_SA_INIT (34)");
            assert_eq!(pkt[19], 0x08, "initiator flag must be set");
            let total = u32::from_be_bytes(pkt[24..28].try_into().unwrap()) as usize;
            assert_eq!(total, pkt.len());

            // Walk payload chain: SA(33) -> KE(34) -> Nonce(40) -> Notify(41) -> 0
            let sa_off = 28;
            assert_eq!(pkt[sa_off], 34, "SA next payload must be KE (34)");
            let sa_len = u16::from_be_bytes([pkt[sa_off + 2], pkt[sa_off + 3]]) as usize;
            let ke_off = sa_off + sa_len;
            assert_eq!(pkt[ke_off], 40, "KE next payload must be Nonce (40)");
            let ke_len = u16::from_be_bytes([pkt[ke_off + 2], pkt[ke_off + 3]]) as usize;
            assert_eq!(ke_len, 8 + ke_bytes);
            assert_eq!(
                u16::from_be_bytes([pkt[ke_off + 4], pkt[ke_off + 5]]),
                dh_group
            );
            let ni_off = ke_off + ke_len;
            assert_eq!(pkt[ni_off], 41, "Nonce next payload must be Notify (41)");
            let ni_len = u16::from_be_bytes([pkt[ni_off + 2], pkt[ni_off + 3]]) as usize;
            let nat_off = ni_off + ni_len;
            assert_eq!(pkt[nat_off], 0, "Notify must be final payload");
            let nat_len = u16::from_be_bytes([pkt[nat_off + 2], pkt[nat_off + 3]]) as usize;
            assert_eq!(nat_off + nat_len, pkt.len());
        }
    }

    #[test]
    fn dtls12_quic_stun_dns_ntp_openers_match_rfc_wire_formats() {
        let dtls = build_dtls12_client_hello();
        assert_eq!(dtls[0], 0x16);
        assert_eq!(&dtls[1..3], &[0xfe, 0xfd]);
        let rec_len = u16::from_be_bytes([dtls[11], dtls[12]]) as usize;
        assert_eq!(13 + rec_len, dtls.len());
        assert_eq!(dtls[13], 0x01, "DTLS ClientHello");

        let quic = build_quic_v1_initial("www.cloudflare.com");
        assert_eq!(quic.len(), 1200, "RFC 9000 §14.1 minimum Initial UDP size");
        assert_eq!(quic[0] & 0xf0, 0xc0, "QUIC Long Header Initial");
        assert_eq!(&quic[1..5], &[0x00, 0x00, 0x00, 0x01], "QUIC v1");

        let stun = build_stun_binding_request();
        assert_eq!(stun.len(), 40);
        assert_eq!(&stun[0..2], &[0x00, 0x01]);
        assert_eq!(&stun[4..8], &0x2112_a442u32.to_be_bytes());
        let expected_fp = crc32_ieee(&stun[..32]) ^ 0x5354_554e;
        assert_eq!(&stun[36..40], &expected_fp.to_be_bytes());

        let dns = build_dns_query();
        assert_eq!(&dns[2..6], &[0x01, 0x00, 0x00, 0x01]);
        assert_eq!(&dns[10..12], &[0x00, 0x01], "EDNS0 OPT ARCOUNT=1");

        let ntp = build_ntp_v4_request();
        assert_eq!(ntp.len(), 48);
        assert_eq!(ntp[0], 0x23);
    }

    #[test]
    fn safe_pad_never_emits_wireguard_type_or_signature_length() {
        for _ in 0..500 {
            let p = safe_pad_packet(32, 160);
            assert!(
                !(1..=4).contains(&p[0]),
                "pad first byte collided with WG type: {}",
                p[0]
            );
            assert!(
                !WG_SIGNATURE_LENS.contains(&p.len()),
                "pad length collided with WG size: {}",
                p.len()
            );
        }
    }

    #[test]
    fn keepalive_decoys_match_active_protocol_without_wg_collision() {
        assert_eq!(build_keepalive_decoy(DecoyProtocol::Off), None);
        assert_eq!(
            build_keepalive_decoy(DecoyProtocol::IkeV2X25519),
            Some(vec![0xff])
        );
        let stun_ka = build_keepalive_decoy(DecoyProtocol::Stun).unwrap();
        assert_eq!(stun_ka.len(), 20);
        assert_eq!(&stun_ka[0..2], &[0x00, 0x11]);
        let dtls_ka = build_keepalive_decoy(DecoyProtocol::Dtls12).unwrap();
        assert_eq!(dtls_ka.len(), 28);
        assert_eq!(dtls_ka[1], 201);
        let quic_ka = build_keepalive_decoy(DecoyProtocol::QuicInitial).unwrap();
        assert_eq!(quic_ka[0] & 0xc0, 0x40);
    }
}
