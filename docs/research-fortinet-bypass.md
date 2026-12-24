# Fortinet / filtered-network bypass — research & implementation notes

Status: researched and implemented in the Rust edition (v0.2.0). This document records
what FortiGate-style networks actually enforce, which standard mechanisms help, what is
built into `rethinkd`, and what this tool cannot defeat. See
[`fortinet-bypass-v2.md`](fortinet-bypass-v2.md) for the deeper 2026 research update
(FortiOS 7.6/8.x DoH/DoQ/ECH controls, DPI-resistant tunnel comparison, and the roadmap
for external Xray/VLESS+REALITY, Hysteria2, WireGuard and diagnostics integration).

> Scope and ethics: Rethink Root implements **standards-based circumvention** — encrypted
> DNS (DoH/DoT) with bootstrap IPs, endpoint probing/auto-fallback, and TLS-wrapped
> user-controlled proxies. It does **not** exploit FortiGate vulnerabilities (e.g.
> CVE-2022-40684 admin auth bypass or FG-IR-24-053 DNS type-65 filter bypass) and does not
> attack the network. Use it only where you are authorised to control your own traffic
> (e.g. your own machine on a college/office Wi-Fi with policy restrictions you are
> permitted to work around), and follow local policy/law.

## 1. What FortiGate / FortiOS can enforce

FortiOS is a full NGFW, not a simple DNS filter. Relevant controls observed in Fortinet
documentation and independent research:

| Control | What it does | Implication for bypass |
| --- | --- | --- |
| DNS filter | Inspects/allows/blocks DNS queries and responses; can force a DNS server | Plain UDP/TCP 53 can be rewritten, redirected or filtered by domain |
| Web filter | Category/IP/domain filtering on HTTP and HTTPS via SNI or full inspection | Blocking is often done by destination SNI/IP, not just DNS |
| Application control | Fingerprints protocols/apps, can block DoT (TCP/853), VPN protocols, proxies | Port 853 and obvious proxy ports are easy to block |
| DNS inspection for DoT/DoH (FortiOS 7.0+) | Explicit-proxy/DoS inspection features for encrypted DNS | Encrypted DNS is not invisible to a FortiGate that is in-path |
| DoH server external blocklists (FortiOS 7.6+) | Ships/maintains lists of known public DoH server IPs/domains (`DoH_Servers`) | Well-known DoH hosts (Cloudflare, Google, etc.) may be blocked by IP or SNI |
| TLS/SSL deep inspection | MITM with enterprise-trusted CA; can see SNI/HTTP host/paths | Defeats SNI-based hiding and custom DoH endpoints if the CA is trusted |
| ECH control (FortiOS 7.6/8.x) | DNS filters can strip ECH config from DNS responses; 8.x can block ECH TLS | ECH cannot be relied on; Rethink Root's rustls client does not advertise ECH anyway |
| Default-deny egress | Only allow-listed destinations/ports leave the network | No client-side technique can reach the outside |

Sources:
- FortiOS 7.0 new feature: DNS inspection with DoT and DoH —
  <https://docs.fortinet.com/document/fortigate/7.0.0/new-features/620551/dns-inspection-with-dot-and-doh>
- FortiOS 7.6.5 administration guide: DNS over TLS and HTTPS —
  <https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/42181/dns-over-tls-and-https>
- FortiOS 7.6.0: External blocklist configuration for DNS over HTTPS servers —
  <https://docs.fortinet.com/document/fortigate/7.6.0/ngfw-web-security-deployment-guide/462534/external-blocklist-configuration-for-dns-over-https-servers>
- FortiOS 8.0.1: Block or allow ECH TLS connections (DNS filters strip ECH from DNS responses) —
  <https://docs.fortinet.com/document/fortigate/8.0.1/administration-guide/447220/block-or-allow-ech-tls-connections>
- FortiOS 7.6.0: DNS filtering in proxy policies —
  <https://docs.fortinet.com/document/fortigate/7.6.0/new-features/963735/dns-filtering-in-proxy-policies>
- FortiGate community: websites not blocked due to ECH —
  <https://community.fortinet.com/fortigate-3/troubleshooting-tip-websites-are-not-blocked-due-to-encrypted-client-hello-ech-214976>
- FortiGate community: HTTPS sites not blocked due to encrypted traffic —
  <https://community.fortinet.com/fortigate-3/troubleshooting-tip-fortigate-fails-to-block-https-websites-due-to-encrypted-traffic-216749>
- FortiOS 7.0.4 proxy inspection breakage thread —
  <https://community.fortinet.com/support-forum-92/7-0-4-break-proxy-inspection-102927/index2.html>
- Compass Security, "Bypassing Web Filters Part 1: SNI Spoofing" (2025) —
  <https://blog.compass-security.com/2025/03/bypassing-web-filters-part-1-sni-spoofing/>
  (shows SNI checks and that FortiGate can add extra SNI validation)
- CleanBrowsing, "How Encrypted DNS Is Used to Bypass Content Filtering Services" —
  <https://cleanbrowsing.org/articles/how-encrypted-dns-is-used-to-bypass-content-filtering-services>
  (DoH over 443 is hard to distinguish from normal HTTPS; blocking 853 stops DoT)
- Tenable plugin for FG-IR-24-053 (DNS type 65 filter bypass) —
  <https://www.tenable.com/plugins/nessus/241531>
  — noted here only to explain why this project does **not** use it: it is a patched vendor
  bug, not a durable supportable feature.

## 2. Mechanisms that work in practice (and what the app implements)

### 2.1 Encrypted DNS with bootstrap IPs (primary)
- **DoH (RFC 8484) over HTTPS/443** looks like ordinary HTTPS. Filtering that only blocks
  plain DNS port 53 (common on guest/college Wi-Fi) stops working once the machine sends
  DoH directly to a resolver. This is the primary bypass.
- **Bootstrap IPs** for well-known resolvers (`cloudflare-dns.com`, `dns.google`,
  `dns.quad9.net`, `dns.adguard-dns.com`) are embedded in `crates/rethink-core/src/http_client.rs`.
  They are used when resolving the DoH hostname through the local system resolver would be
  poisoned or filtered, and the TLS SNI/certificate check still targets the hostname.
- **DoT (RFC 7858) over TCP/853** is supported as a fallback (`upstream.type = "dot"`), but
  is easier to block by port/app control, so DoH is preferred.
- `bypass.rs` probes candidates (DoH first per preference), measures latency, selects the
  first working endpoint, and `/api/bypass/activate` switches `dns.upstream` to it, enables
  DNS + port-53 hijack + protection, restarts the DNS server and re-applies firewall rules.

### 2.2 Custom resolvers
If the network's blocklist blocks known public DoH hosts by SNI/IP (FortiOS ships a DoH
blocklist), a **custom DoH/DoT endpoint** on your own domain/IP (unblocked, port 443) is
more resilient. The bypass UI/API exposes `custom_doh` and `custom_dot`; probing includes
them when set.

### 2.3 TLS-wrapped proxies (for web traffic blocked by app control/SNI)
When the network allows DNS/DoH but blocks a destination by SNI/domain at the firewall,
routing through the user's own proxy can help. The transparent proxy supports:
- `http` (CONNECT) and `socks5`,
- `https` and `socks5s` — the proxy handshake is wrapped in TLS on TCP/443 so it resembles
  ordinary HTTPS and traverses port-based/app-control rules more easily (assuming your proxy
  endpoint is not itself blocked by SNI/IP),
- `bypass_lan` and `bypass_domains` lists so banking/local endpoints stay direct.
The proxy dials through the configured proxy with SNI peeking for bypass decisions; the
exit node still has to be reachable (`17-net`, `14-net` style firewall rules can still block
the destination from the exit if it is inspected there).

### 2.4 Port-53 hijack + filtering
`dns.hijack = true` installs a `RETHINK_DNS` nat chain redirecting outbound port 53 to the
local resolver, so apps that hardcode their own DNS server are still filtered by local
blocklists and resolved through the selected encrypted upstream. On FortiGate networks
where the gateway transparently intercepts port 53 and ignores the client's resolver
choice, the local hijack still matters because queries leaving the machine go over DoH
inside TLS rather than plain 53.

## 3. What this does NOT defeat (honest limitations)

1. **Full TLS deep inspection with a trusted enterprise CA.** If the FortiGate MITMs TLS
   and the machine trusts its CA, it can see the DoH host/path and block it, or inspect
   HTTPS SNI/Host. Custom DoH on a random unblocked domain may still work until categorised.
2. **Default-deny egress / strict allow-listing.** If only a few IPs/ports are reachable and
   your resolver/exit node is not among them, no client-side DNS/proxy trick works.
3. **Blocking all DoH/DoT endpoints by IP/SNI** including custom ones (e.g. only allow
   corporate resolver). Use an external tunnel that blends with allowed traffic if permitted.
4. **ECH.** Rethink Root's rustls client does not enable ECH; FortiOS 8.x can strip/block ECH
   anyway. SNI is visible to an in-path observer.
5. **Application control fingerprinting VPN/tunnel protocols.** A plain HTTP/SOCKS proxy or
   TLS-wrapped proxy on 443 may still be fingerprinted or the exit IP blocked.
6. **No exploitation of FortiGate vulnerabilities.** CVE-2022-40684, FG-IR-24-053 (DNS type
   65 filter bypass) and similar are not implemented and should not be relied on; they are
   patched and unethical to use on networks you do not own.

For networks that need more than encrypted DNS and TLS-wrapped proxy, the documented
external options are DPI-resistant tunnels such as Xray/VLESS+REALITY, Shadowsocks, obfs4,
Snowflake/meek, or a reputable commercial circumvention tool — configured outside this app
and pointed at via the proxy settings if supported. They are intentionally not reimplemented
here.

## 4. Implementation map (Rust)

| Area | Location |
| --- | --- |
| Candidate providers & techniques list | `crates/rethink-core/src/bypass.rs` (`PROVIDERS`, `TECHNIQUES`) |
| Probing (DoH/DoT/plain with timeout + latency) | `crates/rethink-core/src/dns/upstream.rs` (`doh_probe`, `dot_probe`, `plain_probe`) and `bypass.rs::probe_one` |
| DoH/DoT client + bootstrap IPs | `crates/rethink-core/src/http_client.rs`, `crates/rethink-core/src/dns/upstream.rs` |
| Bypass config persistence | `crates/rethink-core/src/config.rs` (`BypassConfig`) |
| API routes | `POST /api/bypass`, `/api/bypass/probe`, `/api/bypass/activate`, `/api/bypass/disable`, `GET /api/bypass` in `crates/rethinkd/src/api.rs` |
| Activation wiring | `Daemon::bypass_activate` / `apply_selected` in `crates/rethinkd/src/daemon.rs` |
| CLI | `rethinkctl bypass status|on|off|probe [--full] [--apply]|activate|set <k> <v>` |
| Native UI page | `crates/rethink-app/src/app.rs` — Bypass page (probe results, techniques, limitations) |
| Web UI | `src/rethinkd/ui/app.js` — Bypass panel |

Config fields (`bypass`): `enabled`, `auto_select`, `prefer` (`doh|dot|plain|system`),
`provider` (`auto|cloudflare|google|quad9|adguard|custom`), `custom_doh`, `custom_dot`,
`probe_on_start`, `last_selected`, `last_probe_at`.

## 5. Verification performed

- `cargo test --workspace` covers config defaults/validation, DNS wire synthesis, blocklist
  parsing/matching, firewall rule generation (IPv4/IPv6 separation, dry-run), proxy SNI and
  bypass-domain matching, bypass candidates/status shape, and live API/CLI/GUI selftest
  integration against a dry-run daemon.
- Live probe in the development environment (`rethinkctl bypass probe`):
  `doh cloudflare https://cloudflare-dns.com/dns-query` succeeded (~25 ms);
  `rethinkctl bypass activate` persisted the DoH upstream and a UDP query to the local
  resolver for `example.com` returned `A 172.66.147.243, 104.20.23.154` via DoH.
- The Fortinet-specific network conditions (port-53 filtering, DoH blocklist, deep
  inspection) cannot be reproduced in this test environment; conclusions about FortiOS are
  taken from the cited documentation and research above, not from live FortiGate testing.
  Full `iptables` enforcement also requires root/CAP_NET_ADMIN and is only tested via rule
  generation and dry-run here.
