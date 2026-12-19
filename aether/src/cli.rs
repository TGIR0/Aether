use std::env;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("{0} requires a value")]
    MissingValue(String),
    #[error("unknown option '{0}'\n\n{usage}", usage = USAGE)]
    UnknownOption(String),
    #[error(
        "--tor-reverse and --psiphon-reverse both want to carry the tunnel; pick one, or put the \
         other inside it with --tor or --psiphon"
    )]
    TwoTunnelCarriers,
    #[error(
        "tor carries tcp only and warp's wireguard endpoints answer on udp alone, so {0} can \
         never be reached through tor; use --masque or --gool, which this mode runs over \
         http/2, or put tor inside the tunnel instead with --tor"
    )]
    UdpOverTor(String),
    #[error(
        "psiphon carries tcp only and warp's wireguard endpoints answer on udp alone, so {0} can \
         never be reached through psiphon; use --masque or --gool, which this mode runs over \
         http/2, or put psiphon inside the tunnel instead with --psiphon"
    )]
    UdpOverPsiphon(String),
    #[error("--bind {0} is not an address and port aether can listen on, such as 127.0.0.1:1819")]
    BadListen(String),
    #[error("--register takes masque, wg, gool, gool-classic, mim or all, not '{0}'")]
    UnknownRegistration(String),
    #[error("--tor-reverse and --psiphon-reverse both want to carry the registration; pick one")]
    TwoRegistrationCarriers,
    #[error("--fragment-mode takes tcp, tls, oob, or disorder, not '{0}'")]
    UnknownFragmentMode(String),
    #[error("--log-format takes text or json, not '{0}'")]
    UnknownLogFormat(String),
    #[error("--log-redact takes off, safe, or strict, not '{0}'")]
    UnknownLogRedact(String),
    #[error("--log-max-mb expects an integer in 1..=1024, not '{0}'")]
    InvalidLogMaxMb(String),
    #[error("--log-max-files expects an integer in 0..=50, not '{0}'")]
    InvalidLogMaxFiles(String),
}

const USAGE: &str = "\
Aether — a censorship circumvention client. It finds a way out of a filtered
network, opens an encrypted tunnel, and serves it as a local SOCKS5 proxy.

Usage:
  aether [OPTIONS]
  aether doctor [--dpi] [--nat64] [--json]
                           run read-only network, PoP, clock-skew, port, NAT64 & optional DPI diagnostics
  aether help              show this text

Run it with no options and it asks for what it needs: protocol, scan mode, IP
version. Every question has a flag, and every flag has an environment variable
of its own. Setting either one is what stops the question being asked, and a
flag beats a variable.

  aether                                   answer the questions as they come
  aether --masque --turbo -4               nothing asked, straight to work
  aether --wg --thorough --noize gfw       classic wireguard on a strict network
  aether --gool --wiw-outer 162.159.192.1:2408 --wiw-inner 188.114.96.1:2408
  aether --mim                             two masque hops, for a different exit
  aether --h3 --handshake-via DE           exit from Germany at full speed

Connection:
  --bind <addr>            local SOCKS5 listen address (default 127.0.0.1:1819)
  --http-proxy <addr>      also expose an HTTP CONNECT proxy on this address
                           (off by default, e.g. 127.0.0.1:1820)
  --proxy-auth <user:pass> require SOCKS5 RFC 1929 / HTTP Basic proxy authentication
  --proxy-auth-file <path> read --proxy-auth credentials from a 0600 file (avoids argv leak)
  --allow-from <cidrs>     allow proxy clients only from these IPs/CIDRs
  --udp-idle-secs <n>      close idle SOCKS5 UDP associations after n seconds (default 120)
  --tun                    enable native L3 TUN mode (Windows WinTun, Linux
                           /dev/net/tun, macOS utun; requires elevated privileges)
  --tun-name <name>        TUN interface name (default aether0; kernel-assigned
                           utunN on macOS)
  --tun-mtu <n>            TUN interface MTU, 576..=9000 (default 1280)
  --tun-ipv4 <cidr>        TUN IPv4 address/prefix (default 172.16.0.2/30)
  --tun-ipv6 <cidr>        optional TUN IPv6 address/prefix (auto from WARP identity or 'off')
  --tun-block-ipv6         install IPv6 blackhole split routes when --tun runs IPv4-only (prevents leaks)
  --tun-no-route           configure the TUN interface without installing split
                           default routes or a peer bypass route
  --tun-bypass-private     drop RFC1918/link-local/multicast/loopback destinations
                           at the TUN boundary (keeps 198.18.0.0/15 Fake-IP)
  --wintun-dll <path>      absolute path to wintun.dll on Windows (default: next
                           to aether.exe)
  --cleanup                clean stale TUN routes from crash-recovery journal and exit
  --upstream <url>         dial out through a proxy already running here, e.g.
                           socks5://127.0.0.1:1080 or http://user:pass@host:8080;
                           tor and psiphon dial through it as well when no tunnel
                           carries them (tor takes a socks5 address only)
  --mark <n>               put this firewall mark (SO_MARK) on every socket aether
                           opens to the internet, e.g. 0xff, so a tun front end on
                           the same Linux router can let them past instead of
                           looping them back in (Linux and Android, needs root or
                           CAP_NET_ADMIN); a name is looked up outside the mark, so
                           without --upstream the calls to the WARP API take an IP
                           address only, see --api-address
  --egress-iface <name>    bind every outgoing socket to this OS network interface
                           (SO_BINDTODEVICE on Linux, IP_BOUND_IF on macOS,
                           IP_UNICAST_IF on Windows)
  --exit-loc <spec>        refuse a tunnel whose exit country is not wanted, checked
                           through the finished tunnel before socks5 serves and again
                           every minute after: !IR,AZ,RU blocks those, DE,SE allows
                           only those. Off unless you pass this flag: without it
                           nothing is looked up and no tunnel is refused
  --exit-loc-secs <n>      how often to recheck the exit country (default 60)
  --stats                  log how much has gone up and down and how long the
                           tunnel has been up (off by default)
  --stats-secs <n>         how often to log that line (default 60)
  --quick-reconnect        auto-accept reconnecting with the last known working gateway
  --no-quick-reconnect     always scan fresh, ignore any saved last-connection gateway
  -4                       scan/connect over IPv4 only (default)
  -6                       scan/connect over IPv6 only
  --dual                   scan/connect over both IPv4 and IPv6
  --ip <v4|v6|both>        the same choice written out
  --peer <ip:port>         force a MASQUE/WireGuard peer, skip scanning
  --wg-peer <ip:port>      force a WireGuard peer (warp-in-warp outer), skip scanning
  --quic-ooo-init          use X25519MLKEM768 key share to split the QUIC Initial
                           ClientHello across two packets and transmit them out of order

Protocol:
  --masque                 use MASQUE over QUIC/HTTP-3 (default)
  --wg, --wireguard, --warp
                           use classic WireGuard
  --gool, --wiw            use gool: a wireguard warp tunnel carried inside a
                           masque one. The wireguard hop is dialled from
                           inside warp through a public NAT64, so cloudflare
                           puts its exit in that NAT64's country rather than
                           yours (see --nat64). Its identity is
                           <masque config>-gool.toml: --register gool makes
                           it, and the tunnel registers one from inside warp
                           when there is none
  --gool-peer <ip:port>    the wireguard endpoint gool dials inside the tunnel
                           (default: the one its registration names, port 2408)
  --nat64 <spec>           how gool, gool-classic and mim reach their inner hop. auto (default)
                           goes through a public NAT64 in DE, NL, GB, FI or US,
                           whichever --exit-loc accepts, and dials directly
                           when none answers or with --handshake-via. A
                           country, or a list such as NL,GB, uses only the
                           NAT64s there; /96 prefixes of your own, such as
                           2a00:1098:2b::1:0:0/96, only those. off always
                           dials directly
  --ingress-nat64 <spec>   dial the outer public IPv4 gateway through an IPv6
                           NAT64 prefix (country or /96) on IPv6-capable ISPs;
                           off by default (loopback/private targets untouched)
  --gool-classic           the older gool: wireguard tunneled in wireguard
  --mim, --masque-in-masque
                           use MASQUE-in-MASQUE: a masque tunnel carried inside
                           another one. The inner hop goes through a public
                           NAT64 the way gool does (see --nat64), on the same
                           carrier for both hops (HTTP/3 in HTTP/3, or --h2 for
                           HTTP/2 in HTTP/2)
  --protocol <name>        masque | wg | gool | mim
  --auto                   probe IPv6/IPv4 and MASQUE transport variants automatically,
                           caching the working selection per identity

Classic gool (WARP-in-WARP) endpoints:
  Naming any of these selects the classic gool. Both hops are found by the
  scan unless you name them here. The port is
  required: which port gets through is exactly what differs between networks,
  so none is assumed for you. Name one hop and the scan finds the other,
  keeping your address out of the sweep. The two hops must be different
  addresses, and naming one selects warp-in-warp on its own, so --gool
  alongside is optional.
  --wiw-outer <ip:port>    the outer hop, the one your network sees
  --wiw-inner <ip:port>    the inner hop, reached through the outer one
  --wiw-peers <out[,in]>   both hops in one value, or only the outer one
  --wiw-scan               scan for both, ignoring any endpoint left in the
                           environment

MASQUE-in-MASQUE endpoints:
  The outer hop is found by the scan and the inner one is picked for you, both
  unless you name them here. The port is required, and the two hops must be
  different addresses. Naming one selects masque-in-masque on its own.
  --mim-outer <ip:port>    the outer hop, the one your network sees
  --mim-inner <ip:port>    the inner hop, reached through the outer one
  --mim-peers <out[,in]>   both hops in one value, or only the outer one
  --mim-scan               find the outer hop by scanning, ignoring any endpoint
                           left in the environment

Scan mode:
  --scan <mode>            turbo | balanced | thorough | verified | stealth | ironclad
  --turbo                  stop at the first candidate that answers
  --balanced               default: collect a few, keep the fastest
  --thorough               sweep whole ranges, for when everything looks blocked
  --verified               dial only the edges measured to answer connect-ip,
                           never a guessed neighbour. On --gool and --mim it also
                           keeps the two hops in separate ranges, which is what
                           moves the exit address; the plain modes are untouched
  --stealth                low-concurrency verified-gateway scan prioritizing
                           non-443 ports (4443, 8095, 8443) with paced probes
  --masque-ports <list>    comma-separated UDP/TCP ports for MASQUE scanning
  --scan-max-bytes <size>  hard byte budget for endpoint scans (e.g. 512K, 2M;
                           protects metered connections)
  --ironclad               open a real tunnel and make a real HTTP request per
                           candidate, so a gateway is only trusted once it has
                           genuinely carried traffic

HTTP/2 connection pool:
  --h2-pool <n>            flow-sharded parallel MASQUE HTTP/2 tunnels (1..=8,
                           default 1; scales throughput when UDP is blocked)

Obfuscation:
  --noize <profile>        off | stealth (light) | firewall (default) | dtls (gfw) |
                           stun | 0rtt | dns | ntp | ikev2 | quic | aggressive
                           RFC-authentic decoy openers + entropy-safe follow-ups for H3 and WG
                           MASQUE and WireGuard; try dtls, quic, or stun on ISPs
                           that filter IKEv2
                           does not get through

Out-of-band QUIC bootstrap:
  --oob-h2                 bootstrap the QUIC/H3 handshake inside a temporary
                           HTTP/2 tunnel, then migrate directly to UDP
  --oob-h2-peer <ip:port>  override the temporary HTTP/2 bootstrap peer
  --oob-region <auto|CC>   bootstrap QUIC/H3 connect-ip via an ephemeral foreign
                           region (auto matches your direct Cloudflare PoP, or a
                           2-letter ISO code like DE), then migrate to direct UDP
                           and tear down the bootstrap carrier (full direct speed
                           with foreign WARP IPv4+IPv6 exit)
  --oob-proxy <url>        use an existing SOCKS5/HTTP proxy for the temporary
                           OOB QUIC bootstrap instead of spawning Psiphon

MASQUE transport:
  --h2, --http2            use HTTP/2 (TCP) instead of HTTP/3 (QUIC)
  --h3, --quic             use HTTP/3 (QUIC), without asking
  --handshake-via <CC|url|nat64>
                           make the HTTP/3 handshake through a helper abroad,
                           then move the connection over to this line: the
                           exit stays where the helper is, and the traffic
                           goes direct at full speed. A two-letter region such
                           as DE starts psiphon there; a socks5:// or http://
                           URL uses that proxy; nat64 or nat64:DE,NL needs no
                           helper and dials through a public NAT64. The helper
                           has to reach the Cloudflare node this line reaches
                           (from Iran, DE does). --exit-loc defaults to the
                           region. It moves the outer hop of --gool and --mim
                           too, so their exit follows. Not with --h2 or -6
  --opener <what>          what goes ahead of every HTTP/3 handshake. Some
                           networks, Iran's among them, cut a UDP flow they do
                           not recognise after a dozen packets, and let one
                           through that starts like a call. stun sends a STUN
                           request first, quic-v2 a QUIC v2 packet the gateway
                           answers, off nothing. auto (default) sends both, and
                           a scan also tries some gateways without the STUN
                           request and keeps to what answers
  --no-quic-v2             leave the QUIC v2 packet out of auto
  --quic-primer <mode>     off | stun | 0rtt | v2 | poly (explicit primer override)
  --quic-cc <algo>         bbr2 | cubic | reno (default bbr2)
  --masque-mtu <n>         inner tunnel MTU (576..=1400 on HTTP/3, 576..=1500 on HTTP/2)
  --quic-migrate-secs <n>  periodic passive UDP port hopping interval in seconds (0=off, min 5)
  --h2-peer <ip:port>      override the peer used for the HTTP/2 transport
  --no-data-check          skip the end-to-end data-plane validation
  --validate-secs <n>      seconds to wait for data-plane validation (default 10)
  --startup-secs <n>       total MASQUE startup deadline (default 30)
  --reconnect-secs <n>     delay before reconnecting after a tunnel drop (default 2)
  --dns <list>             resolvers used inside the tunnel (default 1.1.1.1,1.0.0.1)
  --fragment               fragment the TLS ClientHello on the HTTP/2 transport,
                           WARP API calls, and DoH ECH lookups (off by default;
                           uses single-record TCP byte-1 + SNI split)
  --fragment-mode <m>      fragmentation mode: tcp (default), tls, oob, or disorder
  --fragment-tcp           alias for --fragment-mode tcp
  --fragment-sni           split at the SNI midpoint (default on with --fragment)
  --no-fragment-sni        disable SNI midpoint splitting
  --fragment-size <n|a-b>  fragment chunk size in bytes (default 8-16 tcp, 64-128 tls)
  --fragment-delay <n|a-b> delay between fragments in ms (default 2-10)

TLS:
  the TLS handshakes of the tunnel and its setup, MASQUE over HTTP/2 and HTTP/3,
  the calls to the WARP API and the DoH lookup of --ech-dns, have Chrome's
  fingerprint as BoringSSL writes it, with what these change. The Zero Trust
  sign-in and the bridge fetches check the server's certificate against the
  system's roots; with --team or --tls-verify, the WARP API calls and the DoH
  lookup do too, and the MASQUE gateway's is held to aether's pins
  --masque-sni <names>     the server names the MASQUE handshakes, over HTTP/3 and
                           HTTP/2, put in their ClientHello: one name to always
                           send it, a comma list to pick from, none (omit SNI),
                           *.domain (random subdomain per dial), or auto (default:
                           www.cloudflare.com first, then a few more names of
                           Cloudflare's own). A scan tries about one gateway in
                           four with another name of the list, or with another
                           opener; when only those answer, the run moves to
                           that and keeps it for the next start. The WARP
                           client sends
                           consumer-masque.cloudflareclient.com; the HTTP host,
                           the :authority of the CONNECT request, stays
                           cloudflareaccess.com. With --ech it is the name
                           inside the encrypted ClientHello
  --masque-sni-file <path> load one or more MASQUE SNI entries (domain, none, auto,
                           or *.domain) from a newline- or comma-separated file;
                           # starts a comment
  --tls-verify             hold the certificate of the MASQUE gateway to the
                           pins aether carries, and check the WARP API's and
                           the DoH lookup's against the system's roots (on by
                           default with --team; AETHER_TLS_VERIFY=0 turns it
                           off)
  --insecure               skip the root checks: of the Zero Trust sign-in, the
                           bridge fetches, the WARP API calls and the DoH
                           lookup. The MASQUE gateway stays pinned
  --ech <auto|base64>      enable Encrypted Client Hello on the MASQUE handshakes
                           and the calls to the WARP API, with the key looked up
                           (auto) or given in base64; without a key it can
                           offer, neither goes ahead rather than send a name in
                           the clear. The DoH lookup of the key goes without it
  --ech-dns <url>          the resolver --ech auto asks for the key:
                           udp://ip[:port] or tcp://ip[:port], port 53 unless
                           given, or a DNS-over-HTTPS https:// URL, port 443
                           unless given (default udp://1.1.1.1). After the URL,
                           @address=<ip|name> sends the connection there and
                           @sni=<name> puts that name in the ClientHello; the
                           URL's host stays the HTTP host, e.g.
                           https://doq.dns4all.eu/dns-query@address=2.2.2.2@sni=google.com
  --ech-domain <name>      the domain whose key --ech auto takes
                           (default cloudflare-ech.com)
  --tls-ciphers <list>     TLS 1.2 cipher suites, listed after the TLS 1.3 ones,
                           which stay as they are; names separated by ':', e.g.
                           \"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256\"
                           (default Chrome's, \"ALL:!aPSK:!ECDSA+SHA1:!3DES\").
                           HTTP/3 lists none: QUIC offers TLS 1.3 alone
  --tls13-ciphers <list>   TLS 1.3 cipher suites, in order, standard names
                           separated by ':', e.g.
                           \"TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256\"
                           (default Chrome's order: AES-GCM first on hardware
                           with AES instructions, ChaCha20 first elsewhere)
  --tls-groups <list>      TLS groups, in order (default \"P-256:X25519:P-384\")
  --tls-key-shares <list>  the groups that get a key share, in order, each one
                           of --tls-groups, in its order (default Chrome's: the
                           first group, and the first one of the other kind,
                           post-quantum or not)
  --disable-grease         leave out the GREASE values (RFC 8701) the cipher
                           suites, extensions, groups, key shares and versions
                           carry by default, as Chrome's do
  --enable-grease-sigalgs  put a GREASE value first among the signature
                           algorithms as well, as Chrome does (off by default)
  --tls-sigalgs <list>     signature algorithms, in order, by BoringSSL's names
                           separated by ':', e.g.
                           \"ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256\";
                           the server signs the handshake with one of them
                           (default BoringSSL's: Chrome's eight, then
                           rsa_pkcs1_sha1)
  --tls-cert-compression <list>
                           certificate compression offered, in order, of zlib,
                           brotli and zstd, e.g. \"brotli\" as Chrome offers it;
                           a certificate sent compressed is decompressed
                           (default none)
  --tls-alps <new|old>     offer ALPS for h2 and h3, under the codepoint Chrome
                           sends now (new, 0x44cd) or sent before (old, 0x4469,
                           as Chrome 120) (default none)
  --tls-trust-anchors <list>
                           trust anchor IDs asked for, in order, dotted,
                           separated by ':', e.g. \"11129.9.1:11129.9.4\"
                           (default none)
  --tls-server-padding <n> bytes of padding asked of the server, from 0 to
                           65535, as Chrome asks 6000 (default none)
  --enable-ech-grease      send a GREASE ECH extension when no ECH key is
                           offered, as Chrome and Firefox do (off by default)
  --disable-ocsp-stapling  leave out status_request (OCSP), which Chrome sends
  --insecure               disable TLS certificate checks on Zero Trust sign-in,
                           bridge fetches, and verified API calls
  --disable-sct            leave out signed_certificate_timestamp, which Chrome
                           sends
  --disable-session-ticket leave out session_ticket, which Chrome sends
  --disable-extension-permutation
                           keep BoringSSL's one order of the extensions, where
                           Chrome's change on each handshake
  --tls-chrome-pq          enable Chrome 131+ PQ defaults (X25519MLKEM768,
                           brotli cert compression, ALPS new, ECH GREASE)
  --tls-profile <name>     TLS fingerprint profile: chrome (default), chrome-chacha20,
                           chrome-legacy, firefox, safari, semi-go, semi-python, or random

WireGuard:
  --keepalive <n>          persistent keepalive interval in seconds (default 15)
  --wg-mtu <n>             WireGuard inner IP MTU (576..=1420, default 1280)
  --wg-ports <list>        comma-separated WireGuard UDP ports to scan
  --no-profile-retry       don't retry other obfuscation profiles during scan

DNS:
  --dns accepts udp://ip[:port], tcp://ip[:port], tls://ip[:port][@sni=name] (DoT),
  or https://host/dns-query[@address=ip][@sni=name] (DoH), in addition to plain IPs
  --dns-strategy <mode>    prefer-v4 (default) | prefer-v6 | dual | v4-only | v6-only
  --dns-no-cache           disable the in-memory TTL and negative DNS cache
  --dns-no-stale           disable RFC 8767 serve-stale background refresh

Tor:
  Three ways to use tor, all needing a build made with the tor feature:
  cargo build --release --features tor

  --tor                    carry tor inside the tunnel: aether -> warp -> tor ->
                           internet. The usual proxy keeps the warp exit and a
                           second one, on --tor-bind, comes out of tor. Any
                           transport carries it, with nothing in between, so
                           --wg --tor has the wireguard tunnel carry tor itself
  --tor-reverse            the other way round: dial the tunnel through tor, so
                           warp is reached from a tor exit and your network never
                           sees warp. Tor carries tcp only and the wireguard
                           endpoints of warp answer on udp alone, so this runs
                           masque over http/2, gool's outer hop too, and
                           refuses --wg and --gool-classic
  --tor-only               no tunnel at all: the proxy on --bind is plain tor
  --tor-bind <addr>        where the tor proxy listens with --tor and
                           --tor-reverse (default 127.0.0.1:1820)
  --tor-http <addr>        also serve tor as an http/connect proxy here, for
                           clients that cannot speak socks5 (off by default)
  --tor-bridge-file <path> read bridge lines from this file, one per line, the
                           same shape torrc uses; blank lines and # are skipped
  --tor-relays <what>      running tor relays from onionoo, used as plain
                           bridges: auto (default, alongside bridgedb), only,
                           off, or a count such as 80. bridgedb hands out a
                           handful of bridges that are enumerated and blocked
                           early; onionoo lists every running relay, which is a
                           far larger pool to measure against
  --tor-relay-ports <set>  which relay ports to consider: web (default, only
                           80 and 443, the ports a restrictive firewall tends
                           to leave open) or any. the ports tor itself is known
                           for are always skipped
  --tor-dir <path>         where tor keeps its directory cache and state
                           (default <config>-tor beside the identity file)

  --psiphon                carry psiphon inside the tunnel: aether -> warp ->
                           psiphon -> internet, served on --psiphon-bind
  --psiphon-reverse        the other way round: dial the tunnel through psiphon.
                           psiphon carries tcp only, so this runs masque over
                           http/2, gool's outer hop too, and refuses --wg and
                           --gool-classic
  --psiphon-only           no tunnel at all: the proxy on --bind is plain psiphon
  --psiphon-mode <shape>   auto (default, let psiphon pick), cdn (only fronted
                           meek through a cdn, for networks that block the rest)
                           or direct (no fronting)
  --psiphon-config <path>  a psiphon json config of your own, laid over the
                           built-in one. only needed to use different
                           credentials or server list settings
  --psiphon-cdn-ips <list> addresses to try as cdn fronting edges, comma or
                           space separated. left empty, the list built into
                           psiphon is used
  --psiphon-cdn-sni <list> server names to present to those edges
  --psiphon-cdn-sets <list>
                           which of the edge lists built into psiphon the
                           fronting scan tries: cloudflare, fastly, cloudfront,
                           psiphon-akamai, psiphon-bunny, vercel, github,
                           curated-fronting, legacy-android-overrides. left
                           empty, all of them; named beside --psiphon-cdn-ips,
                           they are tried after those addresses
  --psiphon-bind <addr>    where the psiphon proxy listens with --psiphon and
                           --psiphon-reverse (default 127.0.0.1:1821)
  --psiphon-http <addr>    also serve psiphon as an http/connect proxy here
  --psiphon-region <cc>    ask psiphon to leave from this country, e.g. DE. the
                           log lists what is on offer as AvailableEgressRegions
  --psiphon-dir <path>     where psiphon keeps its data (default
                           <config>-psiphon beside the identity file)
  --psiphon-bin <path>     the psiphon-tunnel-core binary to run, when it is not
                           next to aether, in ./pt, or on PATH
  --native-lib-dir <dir>   Android nativeLibraryDir searched for libpsiphon.so
                           and liblyrebird.so before writable paths
  --psiphon-server-entries <path>
                           a file of server entries psiphon starts with, in the
                           form the remote list unpacks to, so that the first
                           connection does not depend on downloading that list;
                           a fetched list is merged on top of it

  On a network that blocks tor, aether fetches its own bridges from bridgedb and
  finds the pluggable transports already on this machine, tor browser's included.
  Nothing below is needed for that; it is there to override what it picks.

  --tor-bridges            go to bridges at once, without trying tor plainly first
  --no-tor-bridges         never use bridges, however blocked the network looks
  --tor-bridge <line>      a bridge line of your own, instead of the fetched ones.
                           Repeat it for more than one, e.g.
                           --tor-bridge \"obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0\"
  --tor-pt [name=]<path>   the pluggable transport binary a bridge needs, e.g.
                           --tor-pt /usr/bin/lyrebird (obfs4 is assumed) or
                           --tor-pt snowflake=/usr/bin/snowflake-client
  --tor-pt-dir <path>      another folder to look in for those binaries

Zero Trust (WARP for organizations):
  --team <name>            enrol into a Zero Trust organization by team name
  --access-id <id>         service token client id (headless enrolment)
  --access-secret <secret> service token client secret (headless enrolment)
  --access-email <addr>    sign in with a one-time code emailed to this address
  --access-token <jwt>     an enrolment token you already obtained by signing in
                           at https://<team>.cloudflareaccess.com/warp
  --gateway                send http and https through the organization's gateway
                           proxy so its filtering and logging apply (off by default:
                           it adds a hop inside the tunnel and logs your browsing)

Routing (which traffic goes where):
  --route-block <list>     never let these reach the network at all
  --route-direct <list>    send these straight out, bypassing the tunnel
  --route-proxy <list>     force these through the tunnel, overriding direct/block
  --route-ruleset <spec>   load external rule file as action:path (block|direct|proxy)
  --routes <path>          load lists from a file with [block], [direct], [proxy],
                           and [ruleset] sections
                           list entries are comma or newline separated and may be:
                             example.com          the name and every subdomain
                             full:example.com     that exact name only
                             keyword:doubleclick  any name containing it
                             regexp:^ad[0-9]+     a regular expression
                             10.0.0.0/8           a network, or a bare address
                             port:25              a port, or port:3000-3010
                             proto:udp            transport protocol (tcp or udp)
                             private              lan, loopback and cgnat space
                           proxy is checked first, then block, then direct, otherwise the
                           tunnel is used

Local DNS & Fake-IP:
  --dns-listen <ip:port>   serve local UDP+TCP DNS queries through the tunnel with
                           routing policy enforcement (off by default)
  --dns-fakeip             reply to proxied A queries on --dns-listen with synthetic
                           Fake-IPs (0ms lookup) and reverse-map back to domains
  --dns-fakeip-cidr <cidr> IPv4 CIDR pool for --dns-fakeip (default 198.18.0.0/15)

Config files:
  --config <path>          base identity config path (default aether.toml)
  --wg-config <path>       identity config path for WireGuard
  --masque-config <path>   identity config path for MASQUE
                           warp-in-warp adds a second identity of its own beside
                           the wireguard one, named <config>-secondary.toml
  --register <which>       register identities and exit, with no scan and no
                           tunnel: masque, wg, gool (masque and the wireguard
                           identity gool carries inside it, registered from
                           here rather than from inside warp), gool-classic
                           (both wireguard hops), mim (both masque hops) or all
                           five. Each new identity is saved only once WARP is
                           enabled on it. An identity file already
                           there is kept, never replaced; point the config paths
                           at new files to get new keys. With --tor-reverse or
                           --psiphon-reverse the registrations go through that
                           carrier whatever the protocol: they are https, which
                           tor and psiphon carry, so --wg and --gool-classic are
                           refused there only for the tunnel
  --api-address <ip|name[:port]>
                           where the calls to the WARP API, which register and
                           enroll the keys, go: port 443 unless one follows the
                           address, an IPv6 one then in brackets, e.g.
                           162.159.137.105 or [2606:4700:7::a29f:8969]:443
                           (default: the --api-sni name, on 443). With --mark
                           and no --upstream, an IP address only
  --api-sni <name>         the server name the ClientHello of those calls sends
                           (default: the --api-host name); with --ech, the name
                           inside the encrypted ClientHello
  --api-host <name>        the HTTP host of those calls, their Host or :authority
                           (default api.devices.cloudflare.com). With neither
                           --api-sni nor --api-host, an attempt that gets no
                           answer by that name, or a refusal of another server
                           than the API, goes by api.cloudflareclient.com next, and
                           the name the API answers by goes first for the rest
                           of the run. Cloudflare refuses a call whose server
                           name and host differ

Advanced:
  --perf <low|medium|high> force a resource profile instead of auto-detecting from cpu/ram
                           (low: routers/small boards, medium: typical desktop, high: servers)
  --log-level <level>      error | warn | info | debug | trace (default info)
                           info: connection stages, validation, reconnects, retries
                           debug: adds per-tunnel internals useful for troubleshooting
                           trace: everything, including per-packet noise
  --log-format <fmt>       text (default) or json (UTC RFC3339 + structured k=v fields)
  --log-file <path>        also write logs to a size-rotated file (ignored under --ephemeral)
  --log-max-mb <1..1024>   rotate --log-file after this many MiB (default 10)
  --log-max-files <0..50>  number of rotated log files to retain (default 5)
  --log-redact <mode>      off (secrets only, default) | safe (mask device/IPv6/exit) | strict (+destinations)
  --verbose                shortcut for --log-level debug (RUST_LOG overrides both)
  --profile-file <path>    load a declarative TOML or JSON settings profile before startup
  --data-dir <dir>         base directory for identity/state files (anchor for relative paths)
  --ephemeral              RAM-only zero-disk mode: never read or write state files on disk
  --api-listen <ip:port>   enable local HTTP control and Prometheus /metrics endpoint
  --api-token <secret>     require Authorization: Bearer <secret> on control API requests
  --api-token-file <path>  read --api-token secret from a 0600 file (avoids argv leak)
  --healthcheck <addr>     probe local control API /healthz (exit 0 on 200 OK; for Docker)

  -v, --version            show version and exit
  -h, --help, help         show this help and exit

Environment variables:
  Every flag above has one, for scripts and services. The last few have no flag
  of their own.

  AETHER_SOCKS                     --bind
  AETHER_HTTP_PROXY                --http-proxy
  AETHER_TUN                       --tun
  AETHER_TUN_NAME                  --tun-name
  AETHER_TUN_MTU                   --tun-mtu
  AETHER_TUN_IPV4                  --tun-ipv4
  AETHER_TUN_IPV6                  --tun-ipv6
  AETHER_TUN_BLOCK_IPV6            --tun-block-ipv6
  AETHER_TUN_NO_ROUTE              --tun-no-route
  AETHER_TUN_BYPASS_PRIVATE        --tun-bypass-private
  AETHER_WINTUN_DLL                --wintun-dll
  AETHER_UPSTREAM                  --upstream
  AETHER_MARK                      --mark
  AETHER_STATS                     --stats
  AETHER_STATS_SECS                --stats-secs
  AETHER_PROFILE_FILE              --profile-file
  AETHER_API_LISTEN                --api-listen
  AETHER_API_TOKEN                 --api-token
  AETHER_EXIT_LOC                  --exit-loc
  AETHER_EXIT_LOC_SECS             --exit-loc-secs
  AETHER_TOR                       chain for --tor, reverse, or only
  AETHER_TOR_BRIDGES               --tor-bridge, several separated by ;
                                   auto for --tor-bridges, off for --no-tor-bridges
  AETHER_TOR_PT                    --tor-pt, several separated by ;
  AETHER_TOR_PT_DIR                --tor-pt-dir, several separated by ;
  AETHER_TOR_BIND                  --tor-bind
  AETHER_TOR_HTTP                  --tor-http
  AETHER_TOR_BRIDGE_FILE           --tor-bridge-file
  AETHER_TOR_RELAYS                --tor-relays
  AETHER_TOR_RELAY_PORTS           --tor-relay-ports
  AETHER_PSIPHON                   --psiphon (chain), --psiphon-reverse,
                                   --psiphon-only
  AETHER_PSIPHON_CONFIG            --psiphon-config
  AETHER_PSIPHON_MODE              --psiphon-mode
  AETHER_PSIPHON_CDN_IPS           --psiphon-cdn-ips
  AETHER_PSIPHON_CDN_SNI           --psiphon-cdn-sni
  AETHER_PSIPHON_CDN_SETS          --psiphon-cdn-sets
  AETHER_PSIPHON_BIND              --psiphon-bind
  AETHER_PSIPHON_HTTP              --psiphon-http
  AETHER_PSIPHON_REGION            --psiphon-region
  AETHER_PSIPHON_DIR               --psiphon-dir
  AETHER_PSIPHON_BIN               --psiphon-bin
  AETHER_NATIVE_LIB_DIR            --native-lib-dir
  AETHER_PSIPHON_SERVER_ENTRIES    --psiphon-server-entries
  AETHER_PSIPHON_READY_SECS        how long to wait for psiphon to tunnel (180)
  AETHER_TOR_DIR                   --tor-dir
  AETHER_EGRESS_IFACE              --egress-iface
  AETHER_TOR_DIRECT_SECS           how long to try tor plainly before bridges (75)
  AETHER_TOR_STALL_SECS            give up on a bridge after this long with no
                                   headway, however far it got (75)
  AETHER_TOR_BRIDGE_SECS           the longest any one bridge may take (360)
  AETHER_TOR_COUNTRY               ask bridgedb for this country, e.g. ir
  AETHER_TOR_CHECK                 host:port tor must reach before it counts as
                                   working (check.torproject.org:443)
  AETHER_TOR_LOG                   how loud tor is: info, debug or trace
  AETHER_QUICK_RECONNECT           1 or 0, for --quick-reconnect
  AETHER_IP                        --ip: v4, v6 or both
  AETHER_PEER                      --peer
  AETHER_WG_PEER                   --wg-peer
  AETHER_QUIC_OOO_INIT             1 for --quic-ooo-init
  AETHER_PROTOCOL                  --protocol: masque, wg, gool or mim
  AETHER_AUTO                      1 for --auto (automatic MASQUE transport selection)
  AETHER_GOOL_INNER                --gool-peer
  AETHER_NAT64                     --nat64
  AETHER_INGRESS_NAT64             --ingress-nat64
  AETHER_GOOL_MODE                 classic for --gool-classic
  AETHER_WIW_OUTER_PEER            --wiw-outer
  AETHER_WIW_INNER_PEER            --wiw-inner
  AETHER_WIW_PEERS                 --wiw-peers, or auto for --wiw-scan
  AETHER_MIM_OUTER_PEER            --mim-outer
  AETHER_MIM_INNER_PEER            --mim-inner
  AETHER_MIM_PEERS                 --mim-peers, or auto for --mim-scan
  AETHER_SCAN                      --scan
  AETHER_MASQUE_PORTS              --masque-ports (comma-separated port list)
  AETHER_NOIZE                     --noize
  AETHER_MASQUE_HTTP2              --h2 (1), or --h3 (0)
  AETHER_HANDSHAKE_VIA             --handshake-via
  AETHER_OPENER                    --opener
  AETHER_QUIC_V2                   0 for --no-quic-v2
  AETHER_QUIC_PRIMER               --quic-primer (off, stun, 0rtt, v2 or poly)
  AETHER_QUIC_CC                   --quic-cc (bbr2, cubic or reno)
  AETHER_MASQUE_MTU                --masque-mtu (576..=1400 H3, 576..=1500 H2)
  AETHER_QUIC_MIGRATE_SECS         --quic-migrate-secs (0=off, min 5)
  AETHER_MASQUE_H2_PEER            --h2-peer
  AETHER_MASQUE_NO_DATA_CHECK      --no-data-check, MASQUE side
  AETHER_WG_NO_DATA_CHECK          --no-data-check, WireGuard side
  AETHER_MASQUE_VALIDATE_SECS      --validate-secs, MASQUE side
  AETHER_WG_VALIDATE_SECS          --validate-secs, WireGuard side
  AETHER_MASQUE_STARTUP_SECS       --startup-secs
  AETHER_MASQUE_RECONNECT_SECS     --reconnect-secs, MASQUE side
  AETHER_WG_RECONNECT_SECS         --reconnect-secs, WireGuard side
  AETHER_DNS                       --dns
  AETHER_MASQUE_H2_FRAGMENT        --fragment (default off)
  AETHER_MASQUE_H2_FRAGMENT_MODE   --fragment-mode (tcp, tls, oob, or disorder; default tcp)
  AETHER_MASQUE_H2_FRAGMENT_SNI    --fragment-sni / 0 for --no-fragment-sni
  AETHER_MASQUE_H2_FRAGMENT_HEADER 0 to skip 1-byte TCP header split (split at SNI only)
  AETHER_MASQUE_H2_FRAGMENT_SIZE   --fragment-size
  AETHER_MASQUE_H2_FRAGMENT_DELAY  --fragment-delay
  AETHER_MASQUE_SNI                --masque-sni
  AETHER_MASQUE_SNI_FILE           --masque-sni-file
  AETHER_TLS_VERIFY                --tls-verify (on by default with --team)
  AETHER_INSECURE                  1 for --insecure
  AETHER_ECH                       --ech
  AETHER_ECH_DNS                   --ech-dns
  AETHER_ECH_DOMAIN                --ech-domain
  AETHER_TLS_CIPHERS               --tls-ciphers
  AETHER_TLS13_CIPHERS             --tls13-ciphers
  AETHER_TLS_GROUPS                --tls-groups
  AETHER_TLS_KEY_SHARES            --tls-key-shares
  AETHER_DISABLE_GREASE            --disable-grease
  AETHER_ENABLE_GREASE_SIGALGS     --enable-grease-sigalgs
  AETHER_TLS_SIGALGS               --tls-sigalgs
  AETHER_TLS_CERT_COMPRESSION      --tls-cert-compression
  AETHER_TLS_ALPS                  --tls-alps
  AETHER_TLS_TRUST_ANCHORS         --tls-trust-anchors
  AETHER_TLS_SERVER_PADDING        --tls-server-padding
  AETHER_ENABLE_ECH_GREASE         --enable-ech-grease
  AETHER_TLS_CHROME_PQ             1 for --tls-chrome-pq
  AETHER_TLS_PROFILE               --tls-profile
  AETHER_DISABLE_OCSP_STAPLING     --disable-ocsp-stapling
  AETHER_DISABLE_SCT               --disable-sct
  AETHER_DISABLE_SESSION_TICKET    --disable-session-ticket
  AETHER_INSECURE                  1 for --insecure
  AETHER_DISABLE_EXTENSION_PERMUTATION
                                   --disable-extension-permutation
  AETHER_WG_KEEPALIVE              --keepalive
  AETHER_WG_MTU                    --wg-mtu
  AETHER_WG_PORTS                  --wg-ports
  AETHER_WG_NO_PROFILE_RETRY       --no-profile-retry
  AETHER_H2_POOL                   --h2-pool (1..=8, default 1)
  AETHER_TEAM                      --team
  AETHER_ACCESS_CLIENT_ID          --access-id
  AETHER_ACCESS_CLIENT_SECRET      --access-secret
  AETHER_ACCESS_TOKEN              --access-token
  AETHER_ACCESS_EMAIL              --access-email
  AETHER_GATEWAY                   --gateway
  AETHER_QUIC_OOB_H2               1 for --oob-h2 (OOB QUIC bootstrap over H2)
  AETHER_OOB_H2_PEER               --oob-h2-peer
  AETHER_OOB_REGION                --oob-region (2-letter region code, e.g. DE)
  AETHER_OOB_PROXY                 --oob-proxy (temporary bootstrap proxy URL)
  AETHER_ROUTE_BLOCK               --route-block
  AETHER_ROUTE_DIRECT              --route-direct
  AETHER_ROUTES_FILE               --routes
  AETHER_CONFIG                    --config
  AETHER_WG_CONFIG                 --wg-config
  AETHER_MASQUE_CONFIG             --masque-config
  AETHER_REGISTER                  --register
  AETHER_API_ADDRESS               --api-address
  AETHER_API_SNI                   --api-sni
  AETHER_API_HOST                  --api-host
  AETHER_PERF_PROFILE              --perf
  AETHER_LOG_LEVEL                 --log-level
  AETHER_LOG_FORMAT                --log-format (text or json)
  AETHER_LOG_FILE                  --log-file
  AETHER_LOG_MAX_MB                --log-max-mb
  AETHER_LOG_MAX_FILES             --log-max-files
  AETHER_LOG_REDACT                --log-redact (off | safe | strict)
  AETHER_EPHEMERAL                 1 for --ephemeral (zero-disk RAM-only mode)
  AETHER_SCAN_MAX_BYTES            --scan-max-bytes (e.g. 512K, 2M)
  AETHER_EXTRA_MASQUE_PINS         comma-separated backup SPKI SHA-256 hex pins
  AETHER_DNS_STRATEGY              --dns-strategy
  AETHER_DNS_NO_CACHE              1 for --dns-no-cache
  AETHER_DNS_NO_STALE              1 for --dns-no-stale

  AETHER_ROUTE_SNIFF               0 to stop reading the server name from the
                                   first bytes of a connection (on by default,
                                   which is what makes routing rules work behind
                                   a tun front end)
  AETHER_ROUTE_SNIFF_MS            how long to wait for those bytes (default 400)
  AETHER_ROUTE_PROXY               --route-proxy
  AETHER_ROUTE_RULESET             --route-ruleset
  AETHER_WG_ENDPOINT_COOLDOWN_SECS how long an endpoint is left out of rescans once
                                   its tunnel ended twice in a row, each time within
                                   five minutes of starting (default 300)
  AETHER_WG_STALE_SECS             silence on a wireguard tunnel before it counts
                                   as dead (default 35)
  AETHER_HEALTH_PROBE_SECS         interval between data-plane blackhole probes;
                                   0 to disable (default 20)
  AETHER_HEALTH_PROBE_FAILS        consecutive missed probes before reconnecting
                                   (default 2)
  AETHER_HEALTH_PROBE_DNS          DNS server address for data-plane blackhole probes
  AETHER_MASQUE_H2_KEEPALIVE_SECS  HTTP/2 keepalive interval (default 15)
  AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS
                                   how long a keepalive may go unanswered (default 20)
  AETHER_IRONCLAD_PORT             port the ironclad scan makes its real HTTP
                                   request to (default 80)
  AETHER_MAX_CLIENTS               proxy clients served at once; past it new ones
                                   wait for a free slot (default by resources,
                                   512 to 8192)
  AETHER_PROXY_AUTH                --proxy-auth (user:pass)
  AETHER_ALLOW_FROM                --allow-from (comma-separated IPs/CIDRs)
  AETHER_UDP_IDLE_SECS             --udp-idle-secs (default 120)
  AETHER_HALF_CLOSE_SECS           how long a connection the client has finished
                                   sending on may sit silent before it is closed
                                   (default 30)
  AETHER_TCP_KEEPALIVE_SECS        idle time before a keep-alive checks that the
                                   other end of a connection is still there;
                                   three unanswered ones close it (default 60)
  AETHER_TCP_CONNECT_SECS          how long a connection through the tunnel may
                                   take to open (default 30)
  AETHER_REPROVISION               0 to stop replacing an identity Cloudflare has
                                   refused with a freshly registered one
  AETHER_DNS_LISTEN                --dns-listen
  AETHER_DNS_FAKEIP                1 for --dns-fakeip
  AETHER_DNS_FAKEIP_CIDR           --dns-fakeip-cidr
  RUST_LOG                         standard rust log filter; overrides --log-level

After startup the proxy is at the address --bind names, 127.0.0.1:1819 by
default. Check it with:

  curl -x socks5h://127.0.0.1:1819 https://www.cloudflare.com/cdn-cgi/trace

The reply should show a Cloudflare colo and warp=on. By default the proxy binds
loopback without authentication; pass --proxy-auth <user:pass> and --allow-from
<cidrs> whenever binding to a non-loopback address.
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed {
    Run,
    Done,
    Doctor {
        json: bool,
        dpi: bool,
        nat64: bool,
    },
}

pub fn parse_and_apply() -> crate::error::Result<Parsed> {
    parse_args(env::args().skip(1).collect())
}

pub fn parse_args(args: Vec<String>) -> crate::error::Result<Parsed> {
    let mut i = 0;
    let mut dump_config = false;
    let mut doctor = false;
    let mut doctor_json = false;
    let mut doctor_dpi = false;
    let mut doctor_nat64 = false;

    while i < args.len() {
        let arg = args[i].as_str();

        macro_rules! next_value {
            () => {{
                i += 1;
                args.get(i)
                    .ok_or_else(|| CliError::MissingValue(arg.to_string()))?
            }};
        }

        match arg {
            "-v" | "--version" => {
                println!("aether {}", env!("CARGO_PKG_VERSION"));
                return Ok(Parsed::Done);
            }

            "-h" | "--help" | "help" => {
                print!("{USAGE}");
                return Ok(Parsed::Done);
            }

            "doctor" | "--doctor" => {
                doctor = true;
            }
            "--json" => {
                doctor_json = true;
            }
            "--dpi" => {
                doctor_dpi = true;
            }

            "--bind" => set("AETHER_SOCKS", next_value!()),
            "--http-proxy" => set("AETHER_HTTP_PROXY", next_value!()),
            "--proxy-auth" => set("AETHER_PROXY_AUTH", next_value!()),
            "--proxy-auth-file" => {
                let path = next_value!();
                let secret = crate::config::read_secret_file(path, "--proxy-auth-file")?;
                set("AETHER_PROXY_AUTH", &secret);
            }
            "--allow-from" => set("AETHER_ALLOW_FROM", next_value!()),
            "--udp-idle-secs" => set("AETHER_UDP_IDLE_SECS", next_value!()),
            "--tun" => set("AETHER_TUN", "1"),
            "--tun-name" => set("AETHER_TUN_NAME", next_value!()),
            "--tun-mtu" => set("AETHER_TUN_MTU", next_value!()),
            "--tun-ipv4" => set("AETHER_TUN_IPV4", next_value!()),
            "--tun-ipv6" => set("AETHER_TUN_IPV6", next_value!()),
            "--tun-block-ipv6" => set("AETHER_TUN_BLOCK_IPV6", "1"),
            "--tun-no-route" => set("AETHER_TUN_NO_ROUTE", "1"),
            "--tun-bypass-private" => set("AETHER_TUN_BYPASS_PRIVATE", "1"),
            "--wintun-dll" => set("AETHER_WINTUN_DLL", next_value!()),
            "--cleanup" => {
                let cleaned = crate::tun::cleanup_stale_journal(true)?;
                if cleaned {
                    println!("aether: cleaned stale TUN routes and removed recovery journal");
                } else {
                    println!("aether: no stale TUN recovery journal found");
                }
                return Ok(Parsed::Done);
            }
            "--upstream" => set("AETHER_UPSTREAM", next_value!()),
            "--tor" => set("AETHER_TOR", "chain"),
            "--tor-reverse" => set("AETHER_TOR", "reverse"),
            "--tor-only" => set("AETHER_TOR", "only"),
            "--tor-bridge" => append("AETHER_TOR_BRIDGES", next_value!()),
            "--tor-bridges" => set("AETHER_TOR_BRIDGES", "auto"),
            "--tor-bridge-file" => set("AETHER_TOR_BRIDGE_FILE", next_value!()),
            "--tor-relays" => set("AETHER_TOR_RELAYS", next_value!()),
            "--tor-relay-ports" => set("AETHER_TOR_RELAY_PORTS", next_value!()),
            "--no-tor-bridges" => set("AETHER_TOR_BRIDGES", "off"),
            "--tor-pt" => append("AETHER_TOR_PT", next_value!()),
            "--tor-pt-dir" => append("AETHER_TOR_PT_DIR", next_value!()),
            "--tor-bind" => set("AETHER_TOR_BIND", next_value!()),
            "--tor-http" => set("AETHER_TOR_HTTP", next_value!()),
            "--tor-dir" => set("AETHER_TOR_DIR", next_value!()),
            "--psiphon" => set("AETHER_PSIPHON", "chain"),
            "--psiphon-reverse" => set("AETHER_PSIPHON", "reverse"),
            "--psiphon-only" => set("AETHER_PSIPHON", "only"),
            "--psiphon-config" => set("AETHER_PSIPHON_CONFIG", next_value!()),
            "--psiphon-bind" => set("AETHER_PSIPHON_BIND", next_value!()),
            "--psiphon-http" => set("AETHER_PSIPHON_HTTP", next_value!()),
            "--psiphon-region" => set("AETHER_PSIPHON_REGION", next_value!()),
            "--psiphon-mode" => set("AETHER_PSIPHON_MODE", next_value!()),
            "--psiphon-cdn-ips" => set("AETHER_PSIPHON_CDN_IPS", next_value!()),
            "--psiphon-cdn-sni" => set("AETHER_PSIPHON_CDN_SNI", next_value!()),
            "--psiphon-cdn-sets" => set("AETHER_PSIPHON_CDN_SETS", next_value!()),
            "--psiphon-dir" => set("AETHER_PSIPHON_DIR", next_value!()),
            "--psiphon-bin" => set("AETHER_PSIPHON_BIN", next_value!()),
            "--native-lib-dir" => set("AETHER_NATIVE_LIB_DIR", next_value!()),
            "--psiphon-server-entries" => set("AETHER_PSIPHON_SERVER_ENTRIES", next_value!()),
            "--mark" => set("AETHER_MARK", next_value!()),
            "--egress-iface" => set("AETHER_EGRESS_IFACE", next_value!()),
            "--exit-loc" => set("AETHER_EXIT_LOC", next_value!()),
            "--exit-loc-secs" => set("AETHER_EXIT_LOC_SECS", next_value!()),
            "--stats" => set("AETHER_STATS", "1"),
            "--stats-secs" => set("AETHER_STATS_SECS", next_value!()),
            "--quick-reconnect" => set("AETHER_QUICK_RECONNECT", "1"),
            "--no-quick-reconnect" => set("AETHER_QUICK_RECONNECT", "0"),

            "-4" => set("AETHER_IP", "v4"),
            "-6" => set("AETHER_IP", "v6"),
            "--dual" => set("AETHER_IP", "both"),
            "--ip" => set("AETHER_IP", next_value!()),

            "--peer" => set("AETHER_PEER", next_value!()),
            "--wg-peer" => set("AETHER_WG_PEER", next_value!()),
            "--quic-ooo-init" => set("AETHER_QUIC_OOO_INIT", "1"),

            "--wiw-outer" | "--gool-outer" | "--outer-peer" => {
                set("AETHER_WIW_OUTER_PEER", next_value!())
            }
            "--wiw-inner" | "--gool-inner" | "--inner-peer" => {
                set("AETHER_WIW_INNER_PEER", next_value!())
            }
            "--wiw-peers" | "--gool-peers" => set("AETHER_WIW_PEERS", next_value!()),
            "--wiw-scan" | "--gool-scan" => set("AETHER_WIW_PEERS", "auto"),

            "--masque" => set("AETHER_PROTOCOL", "masque"),
            "--wg" | "--wireguard" | "--warp" => set("AETHER_PROTOCOL", "wg"),
            "--gool" | "--wiw" => set("AETHER_PROTOCOL", "gool"),
            "--gool-peer" => {
                set("AETHER_PROTOCOL", "gool");
                set("AETHER_GOOL_INNER", next_value!())
            }
            "--nat64" => {
                if doctor && (i + 1 >= args.len() || args[i + 1].starts_with('-')) {
                    doctor_nat64 = true;
                } else {
                    set("AETHER_NAT64", next_value!());
                }
            }
            "--ingress-nat64" => set("AETHER_INGRESS_NAT64", next_value!()),
            "--gool-classic" => {
                set("AETHER_PROTOCOL", "gool");
                set("AETHER_GOOL_MODE", "classic")
            }
            "--mim" | "--masque-in-masque" => set("AETHER_PROTOCOL", "mim"),
            "--mim-outer" => set("AETHER_MIM_OUTER_PEER", next_value!()),
            "--mim-inner" => set("AETHER_MIM_INNER_PEER", next_value!()),
            "--mim-peers" => set("AETHER_MIM_PEERS", next_value!()),
            "--mim-scan" => set("AETHER_MIM_PEERS", "auto"),
            "--protocol" => set("AETHER_PROTOCOL", next_value!()),
            "--auto" => set("AETHER_AUTO", "1"),

            "--scan" => set("AETHER_SCAN", next_value!()),
            "--turbo" => set("AETHER_SCAN", "turbo"),
            "--balanced" => set("AETHER_SCAN", "balanced"),
            "--thorough" => set("AETHER_SCAN", "thorough"),
            "--verified" => set("AETHER_SCAN", "verified"),
            "--stealth" => set("AETHER_SCAN", "stealth"),
            "--masque-ports" => set("AETHER_MASQUE_PORTS", next_value!()),
            "--scan-max-bytes" => set("AETHER_SCAN_MAX_BYTES", next_value!()),
            "--ironclad" => set("AETHER_SCAN", "ironclad"),

            "--noize" => {
                let value = next_value!();
                if matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "dtls" | "webrtc"
                ) {
                    log::warn!(
                        "[!] --noize dtls emits DTLS 1.2 (16 fe fd), which some ISP DPIs actively block; prefer 'stun', 'gfw', or 'ikev2' if handshakes stall"
                    );
                }
                set("AETHER_NOIZE", value);
            }

            "--h2" | "--http2" => set("AETHER_MASQUE_HTTP2", "1"),
            "--h3" | "--quic" => set("AETHER_MASQUE_HTTP2", "0"),
            "--handshake-via" => set("AETHER_HANDSHAKE_VIA", next_value!()),
            "--opener" => set("AETHER_OPENER", next_value!()),
            "--no-quic-v2" => set("AETHER_QUIC_V2", "0"),
            "--quic-primer" => set("AETHER_QUIC_PRIMER", next_value!()),
            "--quic-cc" => set("AETHER_QUIC_CC", next_value!()),
            "--masque-mtu" => set("AETHER_MASQUE_MTU", next_value!()),
            "--quic-migrate-secs" => set("AETHER_QUIC_MIGRATE_SECS", next_value!()),
            "--h2-peer" => set("AETHER_MASQUE_H2_PEER", next_value!()),
            "--masque-sni" => set("AETHER_MASQUE_SNI", next_value!()),
            "--masque-sni-file" => set("AETHER_MASQUE_SNI_FILE", next_value!()),
            "--ech" => set("AETHER_ECH", next_value!()),
            "--ech-dns" => set("AETHER_ECH_DNS", next_value!()),
            "--ech-domain" => set("AETHER_ECH_DOMAIN", next_value!()),
            "--no-data-check" => {
                set("AETHER_MASQUE_NO_DATA_CHECK", "1");
                set("AETHER_WG_NO_DATA_CHECK", "1");
            }
            "--validate-secs" => {
                let value = next_value!().clone();
                set("AETHER_MASQUE_VALIDATE_SECS", &value);
                set("AETHER_WG_VALIDATE_SECS", &value);
            }
            "--startup-secs" => set("AETHER_MASQUE_STARTUP_SECS", next_value!()),
            "--oob-h2" => {
                set("AETHER_QUIC_OOB_H2", "1");
                if crate::settings::var("AETHER_MASQUE_HTTP2").is_err()
                    && crate::h2_pool::configured_pool_size() <= 1
                {
                    set("AETHER_MASQUE_HTTP2", "0");
                }
            }
            "--oob-h2-peer" => set("AETHER_OOB_H2_PEER", next_value!()),
            "--oob-region" => {
                set("AETHER_OOB_REGION", next_value!());
                set("AETHER_QUIC_OOB_H2", "1");
                if crate::settings::var("AETHER_MASQUE_HTTP2").is_err()
                    && crate::h2_pool::configured_pool_size() <= 1
                {
                    set("AETHER_MASQUE_HTTP2", "0");
                }
            }
            "--oob-proxy" => {
                set("AETHER_OOB_PROXY", next_value!());
                set("AETHER_QUIC_OOB_H2", "1");
                if crate::settings::var("AETHER_MASQUE_HTTP2").is_err()
                    && crate::h2_pool::configured_pool_size() <= 1
                {
                    set("AETHER_MASQUE_HTTP2", "0");
                }
            }
            "--reconnect-secs" => {
                let value = next_value!().clone();
                set("AETHER_MASQUE_RECONNECT_SECS", &value);
                set("AETHER_WG_RECONNECT_SECS", &value);
            }
            "--dns" => set("AETHER_DNS", next_value!()),
            "--fragment" => set("AETHER_MASQUE_H2_FRAGMENT", "1"),
            "--fragment-mode" => {
                let raw = next_value!();
                let mode = raw.trim();
                if !mode.eq_ignore_ascii_case("tls")
                    && !mode.eq_ignore_ascii_case("tcp")
                    && !mode.eq_ignore_ascii_case("oob")
                    && !mode.eq_ignore_ascii_case("disorder")
                {
                    return Err(CliError::UnknownFragmentMode(raw.clone()).into());
                }
                set("AETHER_MASQUE_H2_FRAGMENT", "1");
                set("AETHER_MASQUE_H2_FRAGMENT_MODE", mode);
            }
            "--fragment-tcp" => {
                set("AETHER_MASQUE_H2_FRAGMENT", "1");
                set("AETHER_MASQUE_H2_FRAGMENT_MODE", "tcp");
            }
            "--fragment-sni" => {
                set("AETHER_MASQUE_H2_FRAGMENT", "1");
                set("AETHER_MASQUE_H2_FRAGMENT_SNI", "1");
            }
            "--no-fragment-sni" => set("AETHER_MASQUE_H2_FRAGMENT_SNI", "0"),
            "--fragment-size" => set("AETHER_MASQUE_H2_FRAGMENT_SIZE", next_value!()),
            "--fragment-delay" => set("AETHER_MASQUE_H2_FRAGMENT_DELAY", next_value!()),

            "--keepalive" => set("AETHER_WG_KEEPALIVE", next_value!()),
            "--wg-mtu" => set("AETHER_WG_MTU", next_value!()),
            "--wg-ports" => set("AETHER_WG_PORTS", next_value!()),
            "--no-profile-retry" => set("AETHER_WG_NO_PROFILE_RETRY", "1"),

            "--h2-pool" => set("AETHER_H2_POOL", next_value!()),

            "--config" => set("AETHER_CONFIG", next_value!()),
            "--wg-config" => set("AETHER_WG_CONFIG", next_value!()),
            "--masque-config" => set("AETHER_MASQUE_CONFIG", next_value!()),
            "--register" => set("AETHER_REGISTER", next_value!()),
            "--api-address" => set("AETHER_API_ADDRESS", next_value!()),
            "--api-sni" => set("AETHER_API_SNI", next_value!()),
            "--api-host" => set("AETHER_API_HOST", next_value!()),
            "--profile-file" => set("AETHER_PROFILE_FILE", next_value!()),
            "--config-json" => set("AETHER_CONFIG_JSON_FILE", next_value!()),
            "--data-dir" => set("AETHER_CONFIG_DIR", next_value!()),
            "--ephemeral" => set("AETHER_EPHEMERAL", "1"),
            "--tun-fd" => {
                set("AETHER_TUN_FD", next_value!());
                set("AETHER_TUN", "1");
            }
            "--quic-keepalive" => set("AETHER_QUIC_KEEPALIVE_SECS", next_value!()),
            "--offline-guard" => set("AETHER_OFFLINE_GUARD", next_value!()),
            "--validate-config" => {
                let path = next_value!();
                let parsed = crate::schema::AetherConfig::parse_file(path)?;
                let issues = parsed.validate();
                let report = serde_json::json!({
                    "ok": issues.is_empty(),
                    "schema_version": crate::schema::SCHEMA_VERSION,
                    "issues": issues,
                });
                println!("{report}");
                if !issues.is_empty() {
                    return Err(crate::error::AetherError::Other(format!(
                        "config validation failed with {} issue(s)",
                        issues.len()
                    )));
                }
                return Ok(Parsed::Done);
            }
            "--dump-config" => {
                dump_config = true;
            }
            "--api-listen" => set("AETHER_API_LISTEN", next_value!()),
            "--api-token" => set("AETHER_API_TOKEN", next_value!()),
            "--api-token-file" => {
                let path = next_value!();
                let secret = crate::config::read_secret_file(path, "--api-token-file")?;
                set("AETHER_API_TOKEN", &secret);
            }
            "--healthcheck" => {
                let target = next_value!();
                run_healthcheck(target)?;
                return Ok(Parsed::Done);
            }

            "--team" | "--organization" => set("AETHER_TEAM", next_value!()),
            "--access-id" => set("AETHER_ACCESS_CLIENT_ID", next_value!()),
            "--access-secret" => set("AETHER_ACCESS_CLIENT_SECRET", next_value!()),
            "--access-token" => set("AETHER_ACCESS_TOKEN", next_value!()),
            "--access-email" => set("AETHER_ACCESS_EMAIL", next_value!()),
            "--gateway" => set("AETHER_GATEWAY", "1"),

            "--route-proxy" => set("AETHER_ROUTE_PROXY", next_value!()),
            "--route-ruleset" => set("AETHER_ROUTE_RULESET", next_value!()),
            "--route-block" => set("AETHER_ROUTE_BLOCK", next_value!()),
            "--route-direct" => set("AETHER_ROUTE_DIRECT", next_value!()),
            "--routes" => set("AETHER_ROUTES_FILE", next_value!()),
            "--dns-strategy" => set("AETHER_DNS_STRATEGY", next_value!()),
            "--dns-no-cache" => set("AETHER_DNS_NO_CACHE", "1"),
            "--dns-no-stale" => set("AETHER_DNS_NO_STALE", "1"),

            "--tls-groups" => set("AETHER_TLS_GROUPS", next_value!()),
            "--tls-key-shares" => set("AETHER_TLS_KEY_SHARES", next_value!()),
            "--tls-ciphers" => set("AETHER_TLS_CIPHERS", next_value!()),
            "--tls13-ciphers" => set("AETHER_TLS13_CIPHERS", next_value!()),
            "--disable-grease" => set("AETHER_DISABLE_GREASE", "1"),
            "--enable-grease-sigalgs" => set("AETHER_ENABLE_GREASE_SIGALGS", "1"),
            "--tls-sigalgs" => set("AETHER_TLS_SIGALGS", next_value!()),
            "--tls-cert-compression" => set("AETHER_TLS_CERT_COMPRESSION", next_value!()),
            "--tls-alps" => set("AETHER_TLS_ALPS", next_value!()),
            "--tls-trust-anchors" => set("AETHER_TLS_TRUST_ANCHORS", next_value!()),
            "--tls-server-padding" => set("AETHER_TLS_SERVER_PADDING", next_value!()),
            "--enable-ech-grease" => set("AETHER_ENABLE_ECH_GREASE", "1"),
            "--tls-chrome-pq" => set("AETHER_TLS_CHROME_PQ", "1"),
            "--tls-profile" => set("AETHER_TLS_PROFILE", next_value!()),
            "--disable-ocsp-stapling" => set("AETHER_DISABLE_OCSP_STAPLING", "1"),
            "--disable-sct" => set("AETHER_DISABLE_SCT", "1"),
            "--disable-session-ticket" => set("AETHER_DISABLE_SESSION_TICKET", "1"),
            "--insecure" => set("AETHER_INSECURE", "1"),
            "--disable-extension-permutation" => set("AETHER_DISABLE_EXTENSION_PERMUTATION", "1"),
            "--tls-verify" => set("AETHER_TLS_VERIFY", "1"),
            "--perf" => set("AETHER_PERF_PROFILE", next_value!()),
            "--log-level" => set("AETHER_LOG_LEVEL", next_value!()),
            "--log-format" => {
                let raw = next_value!();
                let fmt = raw.trim();
                if !fmt.eq_ignore_ascii_case("text") && !fmt.eq_ignore_ascii_case("json") {
                    return Err(CliError::UnknownLogFormat(raw.clone()).into());
                }
                set("AETHER_LOG_FORMAT", fmt);
            }
            "--log-file" => set("AETHER_LOG_FILE", next_value!()),
            "--log-max-mb" => {
                let raw = next_value!();
                let parsed = raw.trim().parse::<u64>().ok().filter(|v| (1..=1024).contains(v));
                if parsed.is_none() {
                    return Err(CliError::InvalidLogMaxMb(raw.clone()).into());
                }
                set("AETHER_LOG_MAX_MB", raw.trim());
            }
            "--log-max-files" => {
                let raw = next_value!();
                let parsed = raw.trim().parse::<usize>().ok().filter(|v| *v <= 50);
                if parsed.is_none() {
                    return Err(CliError::InvalidLogMaxFiles(raw.clone()).into());
                }
                set("AETHER_LOG_MAX_FILES", raw.trim());
            }
            "--log-redact" => {
                let raw = next_value!();
                let Some(mode) = crate::logging::RedactMode::parse(raw) else {
                    return Err(CliError::UnknownLogRedact(raw.clone()).into());
                };
                set("AETHER_LOG_REDACT", mode.as_str());
            }
            "--verbose" => set("AETHER_LOG_LEVEL", "debug"),
            "--dns-listen" => set("AETHER_DNS_LISTEN", next_value!()),
            "--dns-fakeip" => set("AETHER_DNS_FAKEIP", "1"),
            "--dns-fakeip-cidr" => set("AETHER_DNS_FAKEIP_CIDR", next_value!()),

            other => {
                return Err(CliError::UnknownOption(other.to_string()).into());
            }
        }

        i += 1;
    }

    if doctor {
        let json = doctor_json
            || crate::settings::var("AETHER_LOG_FORMAT")
                .ok()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("json"));
        return Ok(Parsed::Doctor {
            json,
            dpi: doctor_dpi,
            nat64: doctor_nat64,
        });
    }
    if doctor_json {
        return Err(CliError::UnknownOption("--json".to_string()).into());
    }
    if doctor_dpi {
        return Err(CliError::UnknownOption("--dpi".to_string()).into());
    }

    if dump_config {
        if let Ok(path) = crate::settings::var("AETHER_CONFIG_JSON_FILE") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let parsed = crate::schema::AetherConfig::parse_file(trimmed)?;
                let _ = parsed.apply_to_current(false);
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&crate::schema::dump_active_redacted_json())
                .unwrap_or_else(|_| "{}".to_string())
        );
        return Ok(Parsed::Done);
    }

    Ok(Parsed::Run)
}

fn run_healthcheck(raw: &str) -> crate::error::Result<()> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let stripped = raw
        .trim()
        .strip_prefix("http://")
        .unwrap_or(raw.trim());
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, rest)) => (hp, format!("/{rest}")),
        None => (stripped, "/healthz".to_string()),
    };
    let addr: SocketAddr = host_port.parse().map_err(|_| {
        crate::error::AetherError::Other(format!(
            "invalid --healthcheck address '{raw}' (expected ip:port or http://ip:port/healthz)"
        ))
    })?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf)?;
    let head = String::from_utf8_lossy(&buf[..n]);
    let ok = head
        .lines()
        .next()
        .is_some_and(|l| l.starts_with("HTTP/1.") && l.contains(" 200"));
    if ok {
        Ok(())
    } else {
        Err(crate::error::AetherError::Other(format!(
            "healthcheck failed for {raw}: {}",
            head.lines().next().unwrap_or("empty response")
        )))
    }
}

fn set(key: &str, value: &str) {
    crate::settings::set(key, value);
}

fn append(key: &str, value: &str) {
    match crate::settings::var(key) {
        Ok(existing) if !existing.trim().is_empty() => {
            crate::settings::set(key, format!("{existing};{value}"))
        }
        _ => crate::settings::set(key, value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn parse_args_handles_new_frontier_flags_and_rejects_bad_inputs() {
        let ctx = Arc::new(crate::context::InstanceContext::new());
        crate::context::scope(Arc::clone(&ctx), async {
            let res = parse_args(vec![
                "--ephemeral".into(),
                "--scan-max-bytes".into(),
                "2M".into(),
                "--oob-region".into(),
                "auto".into(),
                "--log-format".into(),
                "json".into(),
                "--log-file".into(),
                "aether.log".into(),
                "--log-max-mb".into(),
                "16".into(),
                "--log-max-files".into(),
                "4".into(),
                "--log-redact".into(),
                "safe".into(),
                "--masque".into(),
            ])
            .unwrap();
            assert_eq!(res, Parsed::Run);
            assert!(crate::config::ephemeral_enabled());
            assert_eq!(crate::settings::var("AETHER_SCAN_MAX_BYTES").unwrap(), "2M");
            assert_eq!(crate::settings::var("AETHER_OOB_REGION").unwrap(), "auto");
            assert_eq!(crate::settings::var("AETHER_LOG_FORMAT").unwrap(), "json");
            assert_eq!(crate::settings::var("AETHER_LOG_FILE").unwrap(), "aether.log");
            assert_eq!(crate::settings::var("AETHER_LOG_MAX_MB").unwrap(), "16");
            assert_eq!(crate::settings::var("AETHER_LOG_MAX_FILES").unwrap(), "4");
            assert_eq!(crate::settings::var("AETHER_LOG_REDACT").unwrap(), "safe");

            assert!(parse_args(vec!["--no-such-flag".into()]).is_err());
            assert!(parse_args(vec!["--bind".into()]).is_err());
            assert!(parse_args(vec!["--fragment-mode".into(), "disorder".into()]).is_ok());
            assert!(parse_args(vec!["--fragment-mode".into(), "bogus".into()]).is_err());
            assert!(parse_args(vec!["--log-format".into(), "yaml".into()]).is_err());
            assert!(parse_args(vec!["--log-redact".into(), "bogus".into()]).is_err());
            assert!(parse_args(vec!["--log-max-mb".into(), "0".into()]).is_err());
            assert!(parse_args(vec!["--log-max-files".into(), "99".into()]).is_err());
            assert!(parse_args(vec!["--healthcheck".into(), "not-a-socket".into()]).is_err());
        })
        .await;
    }
}
