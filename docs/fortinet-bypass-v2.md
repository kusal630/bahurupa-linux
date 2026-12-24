# Fortinet / filtered-network bypass v2 — 2025–2026 research, limits, SNUC test plan, Rust roadmap

Status: design/research note (2026-12-22, updated 2026-12-24 with live SNUC
verification). Supersedes the mechanism survey in
`docs/research-fortinet-bypass.md`; that document remains the record of what v0.2.0
implements, while v0.3.0 adds the verified WARP MASQUE HTTP/2 helper path,
redirect-exempt tunnel CIDRs and live-tested timed public-IP rotation. **This note does
not claim that unrestricted bypass is possible.** It maps
which technique defeats which FortiOS control, where each fails, what worked on SNUC,
and what to build in the Rust workspace.

> **Scope/ethics:** user-authorized traffic on the user's own machine only. No FortiGate
> vulnerability exploitation (e.g. CVE-2022-40684, FG-IR-24-053, CVE-2025-25255), no
> scanning or attacking the network, no bypassing authentication or payment. Rethink Root
> is Apache-2.0; GPL/AGPL/proprietary external tools are **not bundled** — only detected
> if already installed, imported as config, or attached through a user-controlled local
> endpoint. See [§7](#7-implementation-roadmap-rust-workspace) for the integration rule.

## 1. Executive summary

Fortinet bypass is not a single protocol; it is **reachability + DNS correctness +
traffic camouflage + exit selection** in layers:

1. **DNS correctness (implemented, keep as baseline).** DoH over TCP/443 with bootstrap
   IPs, DoT/TCP/853 as fallback, and local port-53 hijack defeat DNS-only/port-53
   filtering and local resolver poisoning. They do **not** hide the destination SNI/IP,
   HTTP `Host`, or DoH query/path from inspection, and a DoH blocklist or blocked resolver
   endpoint defeats them. Custom DoH/DoT on a user-controlled domain helps only while that
   endpoint is reachable and not categorised/blocked.
2. **Exit plane (partly implemented).** A local user-controlled HTTP CONNECT, SOCKS5, or
   TLS-wrapped `https`/`socks5s` proxy on TCP/443 can move TCP web traffic to an exit that
   is not blocked. It is still a proxy: SNI/DNS still show the first hop, the proxy is
   fingerprintable, and traffic beyond it depends on the exit's network. The current
   transparent path is **TCP-only**; UDP/QUIC is not proxied.
3. **Transport camouflage (external tools; orchestration planned).** Xray VLESS +
   REALITY + XTLS Vision, Hysteria2/TUIC over QUIC, AmneziaWG, Tor bridges, SSH, DNS
   tunnels and Tailscale DERP each trade different failures. None defeats default-deny
   egress, and none is permanently undetectable. The strongest practical Rust contribution
   is a **Tunnel Manager** that safely detects/imports external binaries/configs, attaches
   their loopback SOCKS5/HTTP inbounds as managed proxy profiles, health-checks and
   fails over, verifies public IP, exposes layer diagnostics, and provides a kill switch.
   Reimplementing every tunnel in Rust would be high-risk, stale quickly, and would raise
   licensing/packaging problems.

**Hard ceiling.** 100% unrestricted bypass is impossible against (a) full TLS deep
inspection with a genuinely trusted enterprise CA on the endpoint, (b) default-deny egress
or an allowlist that excludes every tunnel endpoint, (c) blocking all UDP/QUIC in addition
to unknown TCP, or (d) active probing/IP-reputation blocking adapted to the protocol. The
UI/CLI/docs must keep saying so. A failed probe or failed tunnel is a valid, honest result.

## 2. What changed in 2025–2026

- **FortiOS inspects encrypted DNS and HTTP/3 more deeply, and can block/strip ECH.** DNS inspection of DoT/DoH works in flow and proxy mode from 7.6.0 [1]; DoQ and DoH3/HTTP3 inspection works in proxy mode with `quic inspect`, and HTTP/3 deep inspection can make browsers fall back to HTTP/2 [2][3]. Deep inspection requires the FortiGate CA to be trusted on the endpoint [6]. FortiOS 8.0.3 adds ECH blocking, ECH outer-SNI filtering and ECH stripping from DNS responses [5]; an external `DoH_Servers` IP blocklist feeds the DNS filter [4].
- **ECH is standardised (RFC 9849, March 2026) but not a general bypass.** FOCI 2025 found Cloudflare was the only major ECH provider and used a static, required outer SNI `cloudflare-ech.com`, trivially blockable by outer SNI; ECH in China/Iran also depends on encrypted DNS that itself is censored [9][10]. FortiOS can block/strip ECH [5], and this project's rustls client does not enable it — treat ECH as unavailable.
- **Domain fronting / SNI spoofing are unreliable by design.** CloudFront rejects SNI/Host mismatch with 421, Fastly enforces certificate-SAN/Host association, and other majors block fronting [18][19][20]. FortiOS explicit proxy has domain-fronting protection; CVE-2025-25255 was a 7.6.0–7.6.3 bypass fixed in 7.6.4, not something to rely on [7]. HTTP/2 coalescing is normal CDN behaviour; deep inspection sees `:authority`/paths.
- **QUIC/UDP tunnels are fast but throttled/blockable, and obfuscation keeps iterating.** USENIX Security 2025 documents QUIC SNI censorship and UDP blocking [11]; Hysteria2 says port hopping fails when UDP as a whole is restricted, and Mimic (fake TCP via eBPF) still uses UDP and cannot combine with port hopping [21][22]. AmneziaWG 1.5→3.1 (Aug 2026, responding to mid-2026 Russian blocking) adds protocol imitation, random headers/padding/timing, but remains UDP [23][24]; kernel module GPLv2, Go MIT, client GPLv3 [25].
- **REALITY/Vision and Tor bridges help but are an arms race.** REALITY redirects unauthenticated probes to a real TLS 1.3/H2 target site and Vision pads inner TLS handshakes/direct-passes after handshake [13][14][15], yet encapsulated TLS handshakes remain fingerprintable [12] and Xray's own example warns there is no 100% guarantee [16]. In 2025 China, obfs4/meek/Snowflake were reported unusable and WebTunnel worked for some [30]; in Oct 2025 CDN77 fronts used by Snowflake/Conjure were blocked [31]. Tailscale says Fortinet with DPI can prevent control-plane connection; otherwise it uses DERP/peer relay over TCP/443 [33][34], and still needs an exit node for general egress.
- **Project baseline (network/time-specific).** Earlier SNUC checks saw Cloudflare DoH (~113 ms), AdGuard DoH (~547 ms) and Cloudflare DoT work while Google/Quad9 DoH and several DoT endpoints timed out; a later snapshot reached all tested DoH/DoT families except Quad9 DoH returns **HTTP 505 to HTTP/1.1** (curl HTTP/2 gets 200). Resolver health must treat 505 as a protocol mismatch and fall back (fallback is WIP in the working tree). SNUC also showed TCP 22/1194/51820 blocked while common web ports were open, and no FortiGate CA in the system trust store. Re-test on every network/profile.

## 3. What a FortiGate can observe or enforce

| Layer | FortiOS control | Bypass implication |
| --- | --- | --- |
| Name resolution | DNS filter, forced DNS, redirect port 53, DoH resolver IP blocklist [4], DNS inspection for DoT/DoH (flow+proxy) [1], DoQ/DoH3 inspection in proxy [2] | Plain 53 is not trustworthy; DoH is best on 443 TCP, but resolvers can be blocked/categorised; custom resolver only raises cost |
| TLS metadata | Certificate inspection sees SNI/ALPN/IP; deep inspection needs enterprise CA trusted on client [6]; ECH block/strip and `ech-outer-sni` [5] | SNI spoofing/fronting is not dependable; ECH unavailable here; deep inspection reads ordinary HTTPS/DoH Host/path |
| Application control | Signatures/behaviour for VPN/proxy/tunnel protocols, ports, flow shape; can block unknown/obfuscated traffic | An endpoint on 443 is not inherently trusted; REALITY/Hysteria2/WireGuard obfuscation only raises cost |
| QUIC/HTTP3 | QUIC/HTTP3 inspection, DoH3/DoQ inspection [2][3] | UDP 443 may be inspected or throttled; do not assume UDP is a free channel |
| Egress policy | Default deny/allowlist, port restrictions, explicit proxy rules; domain-fronting checks in explicit proxy [7][8] | If the tunnel endpoint is not allowed, all client-side techniques fail; report the reachability failure honestly |
| Endpoint trust | System CA store/enterprise profile | A trusted FortiGate CA lets the firewall read/re-sign ordinary TLS; pinned/REALITY clients may fail closed, but then they simply do not connect |

Detection is more than SNI: destination IP reputation, port/protocol, TLS fingerprint (JA3/
JA4/uTLS), packet-size/timing patterns, encapsulated TLS handshakes [12], and active probing
all matter. The defender sees a **first hop** (DNS resolver or tunnel endpoint); a chain can
only reduce what the first hop reveals, never erase the fact that encrypted traffic is
leaving toward that endpoint.

## 4. Mechanism-by-mechanism analysis

| Mechanism | What it actually defeats | What still defeats it / gotchas | Use and licensing stance |
| --- | --- | --- | --- |
| **DoH over TCP/443 + bootstrap IPs; custom DoH; DoT TCP/853; DoQ UDP/853; DoH3 UDP/443** | Port-53/DNS filtering and local DNS poisoning; DoH blends with HTTPS; bootstrap avoids resolving resolver domain through poisoned DNS. DoT is a fallback. | Resolver SNI/IP blocklist [4], DNS deep inspection [1], proxy-mode DoQ/DoH3 inspection [2], UDP blocking/throttling; custom domains can be categorised; Quad9 HTTP/1.1 505 needs fallback. Bootstrap helps DNS only, not IP/SNI blocks. | **Core/implemented.** Harden failover; DoQ/DoH3 and HTTP/2 DoH are P2 unless a concrete provider requires them. RFC 8484/9250 [44][45]. |
| **SNI spoofing, HTTP Host/domain fronting, HTTP/2 coalescing** | Weak, stateless SNI-only filters on a server/CDN that tolerates mismatched SNI/Host and routes by Host; coalescing shares a CDN connection. | CDN 421/SAN-Host enforcement [18][19][20]; FortiOS explicit-proxy domain-fronting checks [7]; deep inspection sees Host/path; still reveals front IP; breaks regularly. | **Not a product feature.** Diagnostic only; never sell as reliable bypass. |
| **ECH (RFC 9849)** | Hides inner ClientHello/SNI from passive SNI filters **if** server and client both support ECH and DNS ECH config is not tampered with. | Only Cloudflare is a major deployment; static `cloudflare-ech.com` outer SNI is blockable [9][10]; FortiOS blocks/strips ECH [5]; client support absent in rustls path. | **Do not implement now.** Document as unsupported; revisit only if server diversity and client stack support change. |
| **Plain HTTP/SOCKS5 proxy; TLS-wrapped `https`/`socks5s` on 443; local transparent proxy** | Destination SNI/URL filtering for TCP when the first hop is allowed and not fingerprint-blocked; TLS wrapper hides proxy CONNECT from a naive SNI rule. | Deep inspection of first-hop TLS; SNI/IP reputation; proxy protocol/app fingerprints; exit may be blocked beyond the proxy; current proxy is TCP-only (HTTP/3/QUIC leaks unless blocked/redirected). | **Implemented baseline.** Keep user-configured exit proxies; add external tunnel attach points and leak controls. |
| **Xray VLESS + REALITY + XTLS Vision + uTLS; RAW/XHTTP/gRPC** | SNI/domain-category blocking and active probing: unauthenticated probes get the real target site; REALITY needs no purchased domain/cert (points at a real TLS 1.3/H2 site); Vision pads TLS-in-TLS handshake and switches to passthrough; uTLS mimics browser ClientHello; RAW/XHTTP/gRPC on TCP/443. | Still needs a reachable server IP/port (443) not blocked/categorised; statistical/encapsulated-TLS fingerprinting, IP reputation, flow analysis; service blocking/allowlist; TLS deep inspection can disrupt handshake; target site must be allowed; Xray examples explicitly say no 100% guarantee [16]. Vision flow can drop UDP/443 to push QUIC to TCP. | **P1 external binary + config generation/import.** Xray-core is MPL-2.0 [17]. Best default external TCP candidate; never bundle server credentials or a server. |
| **CDN-fronted WebSocket / gRPC / XHTTP transports** | Looks like HTTPS to a CDN/edge, can reuse 443 and domain reputation; WebSocket Upgrade is widely allowed. | CDN TLS terminates at edge (SNI/CDN domain visible, deep inspection may inspect paths), CDN ToS/fronting restrictions, WebSocket/gRPC blocked or rate-limited, CDN account/domain needed; not anonymous. | Optional P2 transport for Xray/sing-box import; no CDN account automation. |
| **Shadowsocks 2022 (SIP022)** | AEAD-2022 TCP/UDP proxy with random-looking ciphertext; simple, low overhead, useful behind another transport or on an allowed port. | No TLS camouflage by itself; random/entropy and active-probe behaviour can be fingerprinted; UDP relay and port blocking; server IP reputation. | Optional external profile/import; not primary. Protocol spec [27]. |
| **Trojan** | Performs a real TLS handshake, then authenticates with SHA-224(password); falls back to a real web server for probes; TCP-centric. | Needs valid cert/domain or TLS camouflage; SNI visible; deep inspection reads payload; fewer obfuscation/transport options than Xray; active-probe behaviour must be configured correctly. | Optional external/import; protocol doc [28]. |
| **Hysteria2 / TUIC / QUIC tunnels** | High throughput over lossy/high-RTT links using QUIC/UDP 443; Hysteria2 obfs (Salamander/Gecko), optional port hopping; TUIC similar. | UDP/443 may be blocked/throttled; QUIC SNI/version fingerprinting [11]; port hopping fails if all UDP is throttled/blocked; Mimic stays UDP and cannot combine with port hopping [21][22]; app/flow fingerprints; no UDP proxy path in current app. | **Hysteria2 P1 external import/health check** (MIT [29]); TUIC optional P2; gate on UDP reachability and never offer as only route. |
| **WireGuard / wireproxy / AmneziaWG** | Modern encrypted tunnel; wireproxy exposes a userspace SOCKS5/HTTP proxy without root; AmneziaWG adds handshake/packet obfuscation versions 1.5–3.1. | WireGuard UDP (often 51820) is commonly blocked; wireproxy helps only with a reachable UDP path and TCP proxying; wireproxy UDP relay support must be verified; AmneziaWG still UDP and is an active arms race [23][24]; kernel module needs matching kernel headers/DKMS. | **wireproxy P1 external import (ISC [26]); AmneziaWG P2 external detect/import.** Do not bundle kernel module (GPLv2), Go code (MIT), or client (GPLv3) [25]. |
| **SSH tunnels (`ssh -D`, `-L`, `-R`)** | Ubiquitous; provides SOCKS5/local forward over TCP; useful emergency diagnostic/exit on 443 if SSH daemon is reachable. | Port 22 often blocked; SSH banner/KEX fingerprint on nonstandard ports is not TLS-looking; not high throughput; no full UDP/IP tunnel without extra tools. | Optional P2 detect/attach; no custom client needed. |
| **Tor + obfs4 / Snowflake / meek / WebTunnel** | Crowd anonymity and pluggable transports; Snowflake uses WebRTC volunteers, WebTunnel looks like HTTPS to a bridge; Tor SOCKS5 gives an exit. | Bridges are blocked in waves (China 2025 obfs4/meek/Snowflake, CDN77 fronts blocked Oct 2025 [30][31]); slow high latency; Tor bootstrap/control can be filtered; deep inspection sees bridge SNI/IP; Tor Browser/Tor external. | **External-only P2.** Import user bridge config/attach local Tor SOCKS (typically `127.0.0.1:9050`); do not bundle or claim it defeats DPI. |
| **cloudflared / WARP / MASQUE** | cloudflared is an **origin/reverse** tunnel connector, not general client egress by itself (Apache-2.0, but Cloudflare ToS applies). WARP uses MASQUE/HTTP3 (RFC 9298/9484 CONNECT-UDP/IP) for device egress; local proxy mode requires MASQUE over HTTP/3 UDP, so UDP must work. | WARP client is proprietary (attach/detect only if user installed); Cloudflare ingress IPs/UDP 443/domain can be blocked or throttled; local proxy mode unsupported if MASQUE falls back to HTTP/2; traffic exits via Cloudflare, not arbitrary egress; ToS/branding; not a censorship guarantee. | **P2 attach external local proxy only** if user installs WARP; no redistribution. MASQUE is not a standalone bypass when UDP is blocked. [35][36][37][38] |
| **DNS tunnels: dnstt, Slipstream** | Works through a recursive resolver even with no direct TCP/UDP egress; dnstt supports DoH/DoT resolvers; Slipstream uses QUIC-style reliability/multipath over DNS. | Very low throughput/high latency; resolver must allow the record types/volume; DNS operators and firewalls detect anomalous tunnelling; requires a domain/authoritative server; dnstt original is public domain, forks may be AGPL; Slipstream Apache-2.0. | **P2 last-resort external profile** (e.g. emergency SSH over DNS). Never default. [32][46][47] |
| **Tailscale DERP / peer relay / exit node** | WireGuard packets over HTTPS/TCP 443 DERP relays survive UDP blocking; peer relays and exit nodes provide egress; used on SNUC in earlier tests. | Fortinet DPI can block Tailscale control plane [33]; DERP/control domains/IPs are known and can be blocked; relay adds latency; requires tailnet + exit node; local Tailscale app privileges/routing may conflict with Rethink Root; not a DPI stealth protocol. | Optional P2 detect/status only; document as user-installed exit path, not core bypass. [33][34] |
| **TCP fragmentation / desync (zapret, GoodbyeDPI, SpoofDPI, ByeDPI)** | Splits/reorders/drops packets so simple stateless DPI cannot find SNI in one segment; useful on some ISP/college transparent filters. | Fails against stateful DPI that reassembles streams or deep inspection; can break TLS/HTTP2/middleboxes unpredictably; requires NFQUEUE/root or raw sockets; not a full tunnel and not usable for UDP/QUIC; licensing varies. | **P2 optional diagnostic external helper** only; off by default, never a promise. [39][40][41] |
| **Port hopping / uTLS / MTU handling (cross-cutting)** | Port hopping dodges a rate-limited single UDP port [21]; uTLS hides Go TLS fingerprint; lower MTU avoids fragmentation. | All-UDP blocking/throttling defeats port hopping; Mimic+hopping conflict [22]; uTLS is not a substitute for server-side stealth; QUIC 1200-byte Initials/fragmentation/PMTU blackholes and captive portals break UDP tunnels. | Implement only via external Xray/Hysteria2 configs (P1/P2); tests must probe large UDP/QUIC and TCP fallback. |

**Failure-mode rules distilled**

- Do not infer reachability of UDP/QUIC from DoH/DoT success. Test TCP/443, TCP/853,
  UDP/443 (including a QUIC Initial-sized datagram) and the tunnel endpoint separately.
- Do not treat “HTTPS/443 open” as “proxy/tunnel works”: path/SNI/Host, application
  control, deep inspection and exit-side policy all matter.
- Do not present domain fronting/ECH as features; they are either blocked by CDNs/FortiOS
  or unsupported by this client.
- Do not let a tunnel silently fall back to direct egress while protected; if the tunnel
  is required, implement a kill switch and block UDP/443/QUIC (or relay it) so browsers do
  not bypass a TCP-only proxy via HTTP/3.

## 5. Why 100% is impossible (keep this honest in UI/CLI)

1. **Full TLS deep inspection with a trusted enterprise CA** turns ordinary HTTPS/DoH into
   visible HTTP to the firewall, enabling Host/path/category blocking of resolvers and
   proxies. A pinning/REALITY client may refuse the re-signed certificate and fail closed;
   either way the connection is blocked/broken, and the firewall still sees the endpoint
   IP/port/SNI and flow. No client can guarantee a working path through that policy.
2. **Default-deny egress** that does not allow any reachable resolver/tunnel/CDN endpoint
   makes every client-side mechanism impossible. This is a network-policy boundary, not a
   bug to work around.
3. **UDP/QUIC globally blocked or throttled** removes Hysteria2/TUIC/MASQUE/QUIC advantages;
   only TCP/443 options remain, and those require an allowed endpoint.
4. **Active probing and IP reputation** can identify any public tunnel endpoint over time;
   REALITY/WireGuard obfuscation only changes the cost. There is an ongoing arms race
   (AmneziaWG versions, Tor bridge waves, CDN fronting crackdowns).
5. **ECH and domain fronting are not dependable**: ECH deployment is narrow and
   outer-SNI-blockable; CDNs actively reject fronting. The current app has no ECH support.
6. **Application control and endpoint policy** can block known VPN/proxy/tunnel protocols
   even on 443, and the exit side may separately filter the destination.
7. **No exploitation.** FortiGate CVEs and filter-bypass bugs are patched vendor issues and
   out of scope. Security testing must not probe third-party infrastructure; use only your
   own endpoints and traffic.

## 6. SNUC evaluation matrix and test plan

SNUC is FortiGate-protected Wi-Fi (`10.59.x` in earlier observations), but its policy is
not static: earlier probes blocked Google/Quad9 DoH and several DoT endpoints while
Cloudflare DoH/DoT worked; a later snapshot reached more endpoints and exposed Quad9's
HTTP/1.1 505. Baseline checks also showed no FortiGate CA installed, HTTP/2-only Quad9
working via curl, and blocked TCP 22/1194/51820 with most web ports open. Therefore the
test plan must record time, SSID, gateway and results, and must not hard-code a provider
ordering solely from past runs.

### 6.1 Probe matrix (run from the authorized laptop; use short timeouts)

| # | Layer / probe | Pass signal | Fail / signal to record | Interpretation / action |
| --- | --- | --- | --- | --- |
| T1 | Trust & inspection: `openssl s_client` to a CN site and a random HTTPS site; inspect issuer/chain; check for FortiGate/enterprise root in system trust store | Issuer is public CA, no enterprise MITM cert | Issuer is Fortisphere/enterprise CA or client warning; system trust store contains Fortinet CA | If deep inspection is active, assume ordinary DoH/custom HTTPS is visible; expect category/SNI blocks; do not disable TLS verification |
| T2 | DNS transports: plain UDP/TCP 53 to gateway vs DoH providers (Cloudflare, Google, Quad9, AdGuard) + custom; record HTTP status/ms; test DoT; optionally DoQ/DoH3 | Real answers with low latency; Quad9 505 treated as failure and falls over to DoT/other | Timeouts/TLS reset/HTTP 505/blocked; poisoned answers | Choose working DoH endpoint; keep DoT fallback; flag H2-only resolvers; do not manually pin a failing resolver |
| T3 | Destination policy controls: mismatched SNI/Host to an allowed CDN (421/403 expected); test blocked-category site over direct HTTPS; test through candidate exit | Direct blocked category fails; exit reaches it (for authorized test target only); SNI/Host mismatch rejected | Mismatch accepted (weak filter) or direct reachable (not filtered here) | Confirms whether domain fronting is useless here and whether filtering is SNI/DNS vs URL/TLS |
| T4 | Port & UDP reachability: TCP connect to 443/8443/2053/853/22/1194 on own endpoint/CDN; UDP 443/853/51820 with retries; send QUIC-Initial-sized datagram; test port-hopping range | TCP 443 reachable and stable; UDP 443 replies/does not throttle if QUIC tunnel is planned | TCP ports filtered/timeouts; UDP 443 blackholed or intermittently throttled; 22/1194/51820 blocked | Prefer TCP/443 REALITY/Vision or TLS proxy; use Hysteria2/TUIC/AmneziaWG only if UDP actually passes and is not throttled; test large transfers for throttling |
| T5 | DNS-independent egress: external Tailscale `netcheck`/`status` on user's own tailnet; note DERP vs direct and whether exit node works; check Tailscale control plane reachability | DERP relay present and exit-node traffic flows | Control plane cert error/timeouts or DERP blocked | Optional fallback only; Fortinet DPI can block control plane; do not make Tailscale mandatory |
| T6 | External tunnel profiles: for each user-owned imported profile (Xray REALITY/Vision, Hysteria2, AmneziaWG, TLS proxy, SSH), start/attach local SOCKS/HTTP, query **HTTPS** public-IP echo, fetch an HTTPS target, and resolve a domain | Tunnel handshake succeeds, public IP changes and matches exit, HTTPS target returns expected content, DNS is not leaking | Handshake timeout/TLS alert/UDP blocked/IP unchanged/same-IP skip/leak | Record real error; fail over in order; keep previous working route if any; never claim success without public-IP + HTTPS check |
| T7 | Leak/kill-switch: while protected and tunnel-required, test direct HTTP/HTTPS, UDP/QUIC 443, IPv6, and DNS queries; kill the external tunnel and repeat | No direct egress except tunnel endpoint/DNS/LAN/captive portal; kill switch blocks within the documented window | Any direct app traffic resolves/connects (especially HTTP/3 or IPv6) | Fix firewall/proxy leak before enabling kill switch by default; block UDP/443 or proxy it if TCP-only |
| T8 | Restore/cleanup: stop managed external processes, remove test iptables jumps, restore original config, verify no secrets in logs/API; rotate/remove test credentials | Workspace/config restored; no orphan binary; only redacted auth in logs | Orphan process, open port, secret in activity/API, leftover rule | Always run in a capture/recording session; never leave a test exit configured |

### 6.2 Expected outcome by firewall posture

| Fortinet posture | Likely viable mechanisms | Honest expectation |
| --- | --- | --- |
| DNS-only filtering (port 53 redirected; DoH not blocked) | DoH + bootstrap + port-53 hijack; custom DoH if public resolvers blocked | High success (this is the main shipped feature) |
| DNS + DoH blocklist + port/app control on 853/known VPN ports | Working public/custom DoH, TLS-wrapped proxy on 443, external Xray REALITY/Vision on 443; Hysteria2 only if UDP 443 passes | Network-specific; probe and fail over; DoT/obfs4/QUIC may be blocked |
| Full TLS deep inspection with trusted CA + URL/category policy | Possibly none reliably; pinned REALITY may fail closed; allowed-category/CDN path is policy-specific | Do **not** claim bypass; report inspection/cert issuer and stop |
| Default-deny egress / strict allowlist | None if tunnel endpoint/protocol is not allowed | Report reachability failure; do not attempt exploitation |
| UDP-only throttling/QUIC blocking | TCP REALITY/Vision, TLS proxy, custom DoH, SSH; avoid Hysteria2/TUIC/QUIC-only | Works only if TCP 443 endpoint is allowed; test throughput throttling |

### 6.3 Test order and safety

1. Snapshot original config/protection; run T1–T4 **before** activating any bypass. Do not
   change system CA trust, install enterprise profiles, or disable certificate validation.
2. Test DNS candidates with short timeouts (2–3 s) and bounded probes; activate the best
   working resolver. Verify local port-53 and app resolution.
3. Attach only user-owned/pre-authorized external tunnel profiles; start on loopback,
   verify HTTPS public IP and destination HTTPS, then enable transparent proxy/kill switch.
4. Run T7 leak checks; if a leak exists, keep protected mode blocking the leak or stop the
   test and report. Restore the pre-test state in T8 and delete test profiles/credentials.

## 7. Implementation roadmap (Rust workspace)

Rule: **Rethink Root owns policy, DNS, firewall, profiles, health/failover, diagnostics and UX; external binaries own protocols.** Keep GPL/AGPL code out of the Apache-2.0 workspace. Never auto-download or auto-execute binaries as root; prefer user-installed binaries/configs and per-user launch, or require an already-running local inbound. Never log secrets/tokens/private keys; redact API responses.

### P0 — foundation that makes external tunnels usable and safe

- **Tunnel Manager in `rethink-core`** (new `tunnel.rs`, typed `tunnels` config in `config.rs`): profile kinds (`external-inbound`, `managed-process`, `system-tool`), local SOCKS5/HTTP endpoint, health URL, startup timeout, required ports/protocols, failover order, optional per-network profile keyed by SSID+gateway, and kill-switch policy. Strict import validation (bounded lengths, unknown keys rejected, no shell strings). Integrate with `ProxyConfig`/`ProxyProfile` so `proxy.rs` dials a loopback inbound using existing CONNECT/SOCKS5/TLS-wrapped support.
- **External binary runner/importer** (core + daemon): detect user-installed `xray`, `hysteria`, `wireproxy`, `tor`, `ssh`, `tailscale`, `dnstt-client`, `cloudflared` when present; record version/availability only; import configs with strict parsing and 0600 permissions; run argv arrays (never `sh -c`) with timeouts, kill-on-drop, restart backoff and orphan cleanup; require explicit approval/path, show the exact plan in dry-run, run unprivileged where possible, redact all secrets.
- **Failover/state machine** (`daemon.rs`, `proxy.rs`): ordered route selection = DNS health → selected tunnel/proxy health → public-IP verification over HTTPS through the proxy where feasible → transparent proxy enabled. If all candidates fail, stay protected and report “no working route” (never leak direct). Finish/harden the in-progress rotation feature (API/UI/CLI wiring exists in the working tree): HTTPS-through-proxy verification, backoff/failure handling, same-IP skip, activity events, regression tests.
- **Leak protection / kill switch** (`firewall.rs`, `proxy.rs`): when a tunnel is required and the path is TCP-only, block/redirect UDP/443 (QUIC) and IPv6 equivalents so apps fall back to TCP; allow only loopback, LAN/captive portal, DNS and the tunnel endpoint. Dry-run rule generation stays pure; never install rules in dry-run.
- **Diagnostics API/CLI/UI**: add `/api/tunnel` status/detect/import/test/activate/deactivate (token-auth; no secrets) and `rethinkctl tunnel status|detect|import|start|stop|test`; add a Tunnel/Bypass diagnostics panel in `crates/rethink-app` and the web UI showing §6 layer results (DNS, trust issuer, ports/UDP, SNI/fronting, endpoint, public IP, leaks) and honest failure text; respect selftest/no-window contracts.
- **Resolver hardening + P0 tests**: detect HTTP 505/H2-only DoH and fall back to configured DoT/another DoH; surface last upstream error and selected resolver; short probe timeouts without blocking threads. Tests: config validation/redaction, argv construction, mock SOCKS5/HTTP server, fake binary start/health-fail/kill cleanup, failover ordering, rotation schedule/API, kill-switch dry-run, API/CLI/`--selftest` — all offline.

### P1 — strongest practical external adapters and UX

- **Xray-core adapter**: import/generate client JSON for VLESS + REALITY + XTLS Vision on TCP/443 (RAW; optional XHTTP/gRPC); validate server/target/shortId/publicKey parameters; generate a loopback-only SOCKS/HTTP inbound on an ephemeral port; start external user-installed Xray (MPL-2.0), health-check, never edit the user's original config. Explain REALITY is active-probe resistant, not unblockable [13][16].
- **Hysteria2 adapter**: import/generate user Hysteria2 YAML (MIT) with obfs/port-hopping options; run UDP reachability + throughput/latency probe before offering; warn that Mimic and port hopping are mutually exclusive and all-UDP blocking defeats both [21][22]; keep TCP fallback; never mark viable on DoH-only evidence.
- **WireGuard/wireproxy and AmneziaWG**: attach wireproxy (ISC, no root, local SOCKS5/HTTP; document UDP caveat). Detect/import AmneziaWG config/version externally only (warn on kernel/DKMS maintenance and 2.0→3.1 drift); never bundle GPL kernel/client code [25][26].
- **TLS proxy/custom DNS + UX**: validate custom DoH/DoT URLs/certs, per-profile bootstrap overrides, show latency/status/error and optional TLS-wrapped proxy endpoint test; keep `https`/`socks5s` documented TCP-only. Select tunnel/DNS ordering per SSID+gateway (SNUC profile), with clear active-profile label; Tunnel page with import/test/activate, public-IP refresh/rotation and leak-test controls; no debug text, placeholder domains or secrets.
- **P1 tests**: parser/generator validation (Xray/Hysteria2/wireproxy), mock UDP/TCP probes, fake binary lifecycle, UI snapshot/selftest fields, and a bounded live authorized-SNUC matrix with state restore.

### P2 — optional transports, packaging, platform limits

- **Additional external-only imports**: Tor bridge config/user Tor SOCKS (obfs4/Snowflake/WebTunnel; explain 2025 blocks [30][31]); `dnstt`/Slipstream DNS tunnels as explicit last resort [32][46][47]; `tailscale` status/DERP detection [33][34]; WARP local-proxy attach (proprietary client, ToS, MASQUE/UDP requirement [36][37][38]); sing-box only as optional external adapter (GPLv3 + name clause [42]). `cloudflared` is a reverse connector, not client egress; document only.
- **Transport work in core**: DoQ/DoH3/QUIC-aware probes; UDP relay/TProxy or external sing-box adapter only if true UDP/QUIC app proxying is required; optional external TCP desync helper (zapret/GoodbyeDPI/SpoofDPI) as diagnostic, off by default, no shell-based auto-install [39][40][41].
- **Packaging/platform/tests**: `.deb`/tarball/Flatpak docs list optional external tools as not installed/not required, with licence/source/capability notes; Flatpak may prevent spawning host binaries so attach-to-existing-local-proxy must work unprivileged. Windows/macOS remain attach-only (no fake transparent/firewall capability). Add root/unprivileged daemon tests, process containment, cross-platform cfg checks, live transparent-proxy/kill-switch test, timestamped SNUC re-runs, and RSS/performance guardrails.

**Suggested names (illustrative):** `rethink-core::tunnel`; `config::{TunnelConfig, TunnelProfile, NetworkProfile}`; `/api/tunnel/*`; `rethinkctl tunnel ...`; native `page_tunnel`/Bypass diagnostics. Preserve invariants: validation→400, missing→404, dry-run never spawns iptables or externals, loopback-only listeners, secrets redacted.

## 8. Live SNUC verification (2026-12-24, v0.3.0)

**Outcome: working TCP web bypass with real timed public-IP rotation, within honest
scope.** Tested on SNUC (`10.59.93.238/16`, gateway `10.59.0.1`) with installed
`rethinkd 0.3.0`, protection ON, DNS hijack ON, transparent proxy ON.

### What failed or did not help

- **Direct traffic (root-exempt baseline):** Netflix, Instagram, Twitch and Pornhub
  timed out (3.1–6.0 s); Wikipedia (301), Reddit (200) and YouTube (200) were reachable.
  So SNUC is doing category/SNI-level blocking, not a blanket internet outage.
- **TLS ClientHello fragmentation:** `split5`, `half`, `chunk3` and `record`-boundary
  splitting all timed out/reset against Netflix, same as direct. FortiGate reassembled
  or matched on more than the first packet.
- **Decoy-SNI TLS:** appeared to work for some domains but CDN SNI-dependent single
  certificates produced mismatches (e.g. bet365 returned a different cert); not a
  general solution.
- **Tor on SNUC:** default Tor could not maintain circuits (resets); Tor bridges/
  Snowflake broker and `bridges.torproject.org` were blocked. Two Tor exits had worked
  earlier on network `001` (204.8.96.x / 185.220.x) and proved rotation logic there.
- **Public SOCKS5/HTTP proxies:** sample scans found very few usable exits, and those
  were slow/flaky on blocked sites; not reliable enough for production rotation.
- **WARP WireGuard:** handshake succeeded on UDP/500 (`162.159.192.1:500`), but full
  tunnel data via `wg-quick` did not pass traffic to the internet; not used.

### What worked

- **Cloudflare WARP via MASQUE over HTTP/2 (TCP/443)** using `usque 5.0.0` (MIT).
  Two user services were registered and attached as Rethink Root SOCKS5 profiles
  (`127.0.0.1:18081`, `127.0.0.1:18082`). Endpoints `162.159.198.2` and
  `162.159.199.2` yielded distinct public exits `104.28.225.172` and
  `104.28.225.171` (`api.ipify.org`).
- **Plain user traffic through `RETHINK_PROXY`/`RETHINK_DNS` (no proxy flags):**
  every tested host opened — Netflix 302, Instagram 200, Twitch 200, bet365 403 (site's
  own WAF, reachable), Pornhub 302, Wikipedia 301, Reddit 200, YouTube 200, GitHub 200,
  OpenAI 200, ChatGPT 200, Claude.ai 403 (site WAF), X 200, Discord 200, Disney+ 302,
  Prime Video 200, Spotify 200, BBC 200, Hacker News 200. Times were ~0.6–3.1 s
  (Prime Video up to ~10.6 s), vs. timeouts directly.
- **Rotation:** `rethinkctl proxy-rotate` switched exits and verified the new public IP;
  plain `curl` confirmed the changed IP and Netflix stayed reachable. Timed
  auto-rotation tested with a 20 s interval fired after ~18 s
  (`104.28.225.171 → 104.28.225.172`); restored to 300 s (5 min) and verified again.
- **Loop fix (important):** initially, `RETHINK_PROXY` redirected the helper's own
  TCP/443 to `162.159.x` back into our proxy, causing loops and preventing new helpers
  from connecting. v0.3.0 adds `proxy.exempt_cidrs` with default WARP ranges
  (`162.159.192.0/20`, `188.114.96.0/22`, `2606:4700:103::/48`) emitted as `RETURN`
  rules before `REDIRECT`; IPv4/IPv6 CIDRs are validated and split by family.
- **Packaging/reproducibility:** `rethink-warp-helper` installs pinned `usque`
  (SHA-256 verified), enrolls two devices, sets distinct endpoints, creates two
  `systemd --user` services with auto-restart, and prints the exact rethinkctl setup
  commands. User lingering was enabled for boot-time startup.

### Current honest limits after this work

- The helper is an external MIT-licensed Go binary (Linux x86_64) downloaded on
  demand; it is not embedded in `rethinkd`, and Windows/macOS builds do not include it.
- Transparent redirect proxies **TCP only**; UDP/QUIC is not relayed (tests here still
  worked because HTTPS falls back over blocked/rejected UDP).
- WARP endpoints must remain reachable; a network blocking Cloudflare WARP,
  default-deny egress, full TLS deep inspection with a trusted CA, ECH stripping, or
  active WARP/IP blocklists will still defeat this. HTTP 403/429 from a website's own
  WAF/CAPTCHA is not a tunnel failure.
- Port probes on the earlier SNUC subnet showed many ports open; on the later SNUC
  subnet all tested ports to 1.1.1.1 appeared open. Only TCP/443 WARP was relied on,
  so this does not change the implementation.

## Sources

1. FortiOS 7.6.6 — DNS inspection with DoT and DoH (flow/proxy, deep inspection): <https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/620551/dns-inspection-with-dot-and-doh>
2. FortiOS 7.6.6 — DNS over QUIC and DNS over HTTP/3 (transparent/local-in, proxy mode, QUIC inspect): <https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/8405/dns-over-quic-and-dns-over-http3-for-transparent-and-local-in-dns-modes>
3. FortiOS 7.6.6 — Inspecting HTTP/3 traffic: <https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/440398/inspecting-http3-traffic>
4. FortiOS 7.6.0 — External blocklist for DNS over HTTPS servers (`DoH_Servers`): <https://docs.fortinet.com/document/fortigate/7.6.0/ngfw-web-security-deployment-guide/462534/external-blocklist-configuration-for-dns-over-https-servers>
5. FortiOS 8.0.3 — Block or allow ECH TLS connections (outer SNI, DNS ECH stripping): <https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/447220/block-or-allow-ech-tls-connections>
6. FortiOS 8.0.0 — SSL/TLS deep inspection best practices (CA trust requirement): <https://docs.fortinet.com/document/fortigate/8.0.0/best-practices/598577/ssl-tls-deep-inspection>
7. Fortinet PSIRT FG-IR-24-372 / CVE-2025-25255 — domain-fronting protection bypass in explicit web proxy (fixed 7.6.4+): <https://fortiguard.fortinet.com/psirt/FG-IR-24-372>
8. FortiOS firewall policies (default/implicit deny): <https://docs.fortinet.com/document/fortigate/latest/handbook/554066/firewall-policies>
9. RFC 9849 — TLS Encrypted Client Hello (March 2026): <https://www.rfc-editor.org/rfc/rfc9849.html>
10. FOCI 2025 — Encrypted Client Hello in Censorship Circumvention (Cloudflare-only major deployment, static outer SNI): <https://petsymposium.org/foci/2025/foci-2025-0016.pdf>
11. USENIX Security 2025 — Exposing and Circumventing SNI-based QUIC Censorship of the Great Firewall of China: <https://www.usenix.org/system/files/usenixsecurity25-zohaib.pdf>
12. USENIX Security 2024 — Fingerprinting Obfuscated Proxy Traffic with Encapsulated TLS Handshakes: <https://www.usenix.org/system/files/usenixsecurity24-xue-fingerprinting.pdf>
13. Xray REALITY transport documentation: <https://xtls.github.io/en/config/transports/reality.html>
14. Xray VLESS outbound/XTLS Vision flow documentation: <https://xtls.github.io/en/config/outbounds/vless.html>
15. Xray example — VLESS TCP XTLS Vision REALITY: <https://github.com/XTLS/Xray-examples/blob/main/VLESS-TCP-XTLS-Vision-REALITY/REALITY.ENG.md>
16. Xray example — VLESS TCP XTLS Vision (no 100% unblock guarantee): <https://github.com/XTLS/Xray-examples/blob/main/VLESS-TCP-XTLS-Vision/README.ENG.md>
17. Xray-core license (MPL-2.0): <https://github.com/XTLS/Xray-core/blob/main/LICENSE>
18. AWS CloudFront — domain fronting / 421 Misdirected Request: <https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html>
19. Fastly — 421 errors / Host–certificate mismatch: <https://www.fastly.com/documentation/guides/concepts/errors>
20. Compass Security (2025) — Bypassing Web Filters Part 3: Domain Fronting: <https://blog.compass-security.com/2025/03/bypassing-web-filters-part-3-domain-fronting>
21. Hysteria 2 — Port Hopping (fails if UDP as a whole is restricted): <https://hysteria.network/docs/advanced/Port-Hopping/>
22. Hysteria 2 — Mimic (fake TCP; still UDP; incompatible with port hopping): <https://hysteria.network/docs/advanced/Mimic>
23. Amnezia Docs — AmneziaWG protocol/versions: <https://docs.amnezia.org/documentation/amnezia-wg>
24. Amnezia — AmneziaWG 3.1 (Aug 2026): <https://amnezia.org/blog/amneziawg-3-1-is-here>
25. AmneziaWG licensing — kernel module GPLv2: <https://github.com/amnezia-vpn/amneziawg-linux-kernel-module>; client GPLv3: <https://github.com/amnezia-vpn/amnezia-client>
26. wireproxy (ISC; userspace WireGuard SOCKS5/HTTP proxy): <https://github.com/windtf/wireproxy>
27. Shadowsocks SIP022 AEAD-2022 ciphers: <https://shadowsocks.org/doc/sip022.html>
28. Trojan protocol documentation: <https://github.com/trojan-gfw/trojan/blob/master/docs/protocol.md>
29. Hysteria 2 (MIT): <https://github.com/HyNetworks/hysteria>
30. Tor Project forum (2025) — China feedback: obfs4/meek/Snowflake unusable; WebTunnel worked: <https://forum.torproject.org/t/feedback-from-china-april-2025-increased-gfw-censorship-obfs4-meek-snowflake-unusable-webtunnel-connects-but-is-quickly-blocked/18233>
31. Tor Project forum (Oct 2025) — Snowflake/Conjure CDN77 front blocked: <https://forum.torproject.org/t/snowflake-and-conjure-inaccessible-due-to-cnd77-blockage-try-this-workaround/20650>
32. dnstt — DoH/DoT-capable DNS tunnel (original public domain; Cure53 audit): <https://www.bamsoftware.com/software/dnstt/>
33. Tailscale — Using Tailscale with your firewall (Fortinet/FortiGate DPI row): <https://tailscale.com/docs/integrations/firewalls>
34. Tailscale — Firewall ports / DERP over TCP 443: <https://tailscale.com/docs/reference/faq/firewall-ports>
35. Cloudflare blog — Zero Trust WARP tunneling with MASQUE: <https://blog.cloudflare.com/zero-trust-warp-with-a-masque>
36. Cloudflare One docs — Client modes, local proxy mode requires MASQUE over HTTP/3: <https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/configure/modes/>
37. Cloudflare WARP modes documentation: <https://developers.cloudflare.com/warp-client/warp-modes/>
38. Cloudflare WARP legal/application terms (proprietary client; attach only): <https://developers.cloudflare.com/warp-client/legal/>
39. zapret documentation (packet splitting/desync): <https://github.com/bol-van/zapret/blob/master/docs/readme.en.md>
40. GoodbyeDPI: <https://github.com/ValdikSS/GoodbyeDPI>
41. SpoofDPI user guide: <https://spoofdpi.dev/user-guide/tls/>
42. sing-box license (GPL-3.0-or-later with name clause): <https://github.com/SagerNet/sing-box>
43. cloudflared (Apache-2.0 origin/reverse connector): <https://github.com/cloudflare/cloudflared>
44. RFC 8484 — DNS Queries over HTTPS (DoH): <https://www.rfc-editor.org/rfc/rfc8484.html>
45. RFC 9250 — DNS over Dedicated QUIC Connections: <https://www.rfc-editor.org/rfc/rfc9250.html>
46. Slipstream — DNS tunnel (Apache-2.0): <https://github.com/EndPositive/slipstream>
47. RFC 9298 — Proxying UDP in HTTP; RFC 9484 — Proxying IP in HTTP: <https://datatracker.ietf.org/doc/rfc9298/> and <https://www.rfc-editor.org/rfc/rfc9484.html>
