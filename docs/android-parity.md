# Android parity audit — Android DNS firewall reference vs Bahurupa (Linux)

Status: 2026-12-31 (v0.11.0; feature parity from v0.4.0, v0.6.0 is lifecycle + Bahurupa rebrand, v0.7.1 fixes Logs/Activity consistency and mode feedback, adds strict fresh-IP rotation, per-profile public-IP probing/duplicate reporting, contacted-country heat + classic world maps, and redesigned navigation icons; v0.7.2 fixes DNS bypass armed-state accuracy, transactional activation, the profile-probe status race and adds the Windows CI release; v0.7.3 fixes the Configure theme preview reverting on background polls, adds source-app attribution for blocked DNS/proxy requests in Statistics and Logs, and makes bypass status honest about unprobed/unverified resolvers; v0.7.4 adds top requested domains for allowed+blocked traffic with source-app counts in Statistics and hides cached working-probe counts while bypass is off; v0.7.5 improves source-app attribution for systemd-resolved users via varlink peer lookup and grants the packaged root service CAP_DAC_READ_SEARCH so other users’ process fds can be mapped; v0.8.0 persists query/activity statistics and app-usage samples across restarts and updates, lists all installed plus running applications while enforcing per-UID rules, adds inline block-domain/DNS-log actions with query-scoped All logs, enlarges Firewall application/monitor panes, and standardizes exit-pool defaults at 20 slots per transport with per-install random Tor isolation credentials). v0.9.0 adds per-app privacy presets with curated/public-list provenance, per-app DNS/firewall/proxy/hijack bypass layers, per-app blocked counts with recent blocked queries and one-click unblock, config backup recovery, the “Unrestricted Network” rename, and public-IP check/change/auto-rotation controls in the web UI. v0.10.0 makes Cloudflare WARP strictly opt-in with explicit data disclosure while defaulting the exit-pool helper to 40 credential-isolated Tor slots, exempts Tailscale private/MagicDNS traffic and enables forwarding sysctls best-effort, fixes DNS restart bind races, enlarges Firewall scroll areas with faster scrolling, and removes the duplicate legacy desktop entry. v0.11.0 adds a dedicated Applications page (per-app allowed/blocked queries with inline block/unblock and per-layer bypass permissions), user-selectable custom firewall rules with per-rule attribution, reliable Unrestricted Network on/off buttons, and WARP profile deduplication replacing duplicate WARP exits with extra Tor profiles. Scope: feature parity tracking. Sources: this repo
(`crates/`, `docs/api.md`, `PROJECT_STATUS.md`) and the Android reference project README
(reference project README, fetched 2026-12-22). Items marked *(assumed)* are
known app behavior not stated in that README; verify against a current build before
treating them as hard requirements.

Legend: **impl** = implemented, **part** = partial, **miss** = missing.

## 1. Feature matrix

| Area | Android reference (expected) | Bahurupa Linux (current) | Gap |
| --- | --- | --- | --- |
| DNS filtering & blocklists | Cloud resolver with user denylists/allowlists; ~100+ list catalog; per-app DNS rules; DNS rewrites | **part** — 7 built-in categories + builtin seed, 8 one-click preset lists, custom URL lists (hosts/domains/dnsmasq/wildcard/adblock), walk-up suffix matching, local rewrites (`blocklists.rs`, `/api/blocklists*`, `/api/dns/rewrite`) | Catalog breadth (not 100+ categories), per-app DNS rules, CNAME rewrites |
| Custom domain rules | Wildcard/regex denylists, allowlist overrides, rewrites | **impl (v0.4.0)** — exact domains, `*.wildcard` subdomains and `re:<regex>` block/allow rules via `normalise_domain_rule`; local A/AAAA rewrites for exact/wildcard domains (`domains.rewrites`, `POST /api/dns/rewrite`, DNS page UI) | Rule tags/labels; CNAME targets |
| Per-app firewall | Per-app allow/block by UID, no root (VPNService) | **impl** — `iptables -m owner --uid-owner` chains `RETHINK_APPS`, policy allow/block, `/proc` discovery (`firewall.rs`, `/api/apps`, `/api/policy`) | Root/CAP_NET_ADMIN required; no conditions (see automation) |
| Encrypted DNS | DoH, DoT, **DNSCrypt**, **ODoH**, custom endpoints, WireGuard DNS | **part** — DoH (POST, rustls, bootstrap IPs) + DoT, plain/system (`dns/upstream.rs`, `/api/dns/upstream`) | DNSCrypt and ODoH missing; DoH is HTTP/1.1 only (Quad9 505 bug) |
| Proxy / VPN / transparent proxy | TCP+UDP over SOCKS5, HTTP CONNECT, WireGuard; split tunnel | **part** — TCP-only transparent proxy (`SO_ORIGINAL_DST`), http/socks5/https/socks5s, profiles import, WireGuard `.conf` import via wireproxy helper, optional QUIC/UDP-443 block so browsers fall back to TCP (`firewall.block_quic`) | No UDP/QUIC relay, no per-app routing |
| Public-IP rotation / proxy profiles | Multi-hop upstreams, per-app tunnel selection, RPN exit network | **impl** — profiles import/use/test; strict verified manual + timed rotation across saved profiles with real exit-IP checks (never silently reuses an IP; per-profile observed public IPs + duplicate warnings), API/CLI/UI/tests; `exempt_cidrs` for local tunnel helpers | No per-app tunnel selection or multi-hop chaining; needs ≥2 working exit profiles with distinct public IPs |
| Filtered-network bypass | Not a product feature (encrypted DNS is default) | **impl** — DoH/DoT/plain probing, provider auto-select, activate/disable (`bypass.rs`, `/api/bypass*`, UI page), plus optional `rethink-warp-helper` WARP MASQUE HTTP/2 exits verified on filtered Wi-Fi | Linux-only extra; honest DPI/ECH limits documented |
| Logs & activity | DNS log with latency, per-app filter, search; connection log | **part (v0.7.5)** — DNS ring log (no latency) + activity events, search/filter/tabs (`activity.rs`, `/api/activity`, `page_logs`); allowed and blocked DNS queries and blocked proxy SNI/Host rejects carry best-effort source-app attribution (`app`/`uid`, shown as per-event badges and in Statistics top blocked/top requested domains) | No per-query latency, no per-app DNS filtering rules, no export |
| Statistics / GeoIP / network monitor | Per-app connection report card, data usage, charts | **impl (v0.7.5)** — query series/hourly, top blocked and top requested (allowed &amp; blocked) domains with source-app attribution, types, GeoIP country/ASN (`geo.rs`, `/api/stats*`, `page_stats`) with a single contacted-country heat world map and explicit legend, plus per-app connection/process monitor with 10-minute ring and live UI panel (`GET /api/apps/usage`, Firewall page) | Historical per-app bytes timeline beyond iptables counters; charts on Stats page |
| Firewall custom rules | IP + domain denylists, app categories | **part (v0.4.0)** — IPv4/IPv6 address/CIDR denylist dropped in family-appropriate iptables/ip6tables chain before app policy (`firewall.ip_denylist`, `POST /api/firewall`, Firewall UI) | Automatic domain→resolved-IP feeding and nftables sets; app categories |
| App policies / conditions | Screen on/off, foreground/background, metered/unmetered, store categories | **part** — global policy + per-app allow/block only (`firewall.apps`, `firewall.policy`) | No condition engine; no category grouping |
| Themes / settings | Light/dark/auto, accent, per-screen prefs | **impl** — 7 themes, modern Material-inspired redesign with bundled Inter/JetBrains Mono fonts (`assets/fonts`, `theme.rs`, `app.rs`), Configure page | Accent picker, per-screen prefs still missing |
| Automation / scheduling | Rules per Wi-Fi network, time/state triggers | **part** — timed proxy rotation scheduler implemented (1 s–30 days); no general automation engine | Per-SSID/per-network profiles, time windows, lock-screen rules |
| WireGuard / other tunnels | Multi-hop WireGuard, split tunnel, external tunnels | **miss** — documented as external software (`bypass.rs` limitations) | Native WireGuard + route/app selection |
| Backup / config import-export | Export/import settings & rules *(assumed)* | **impl** — `GET/POST /api/config` (token never exported, `settings.listen` preserved), UI backup section | Add rotation/profiles to export (automatic), optional scheduled backup |
| Permissions / privilege model | No root, single VPN slot, always-on VPN | **part** — one-time admin prompt persists per-user decision, root systemd service (enabled at boot) vs honest standard mode; root/user login autostart toggles in Configure, API and CLI (`--service-autostart`, `/api/service*`); `privileged/limited/admin_available/features` in status | No polkit-free CAP_NET_ADMIN split; unprivileged = no per-app/transparent |
| Updates / versioning | Store + in-app release check *(assumed)* | **part** — `v0.3.0`, CI release workflow, `.deb`/tarball; no in-app update check | Update check/notify, changelog in About |
| Platforms | Android 6+ (Play/F-Droid), Fire OS | **part** — Linux primary; Windows/macOS compile via cfg with honest limited mode | Linux-only data plane; packaging (Flathub) pending |
| Widgets / quick actions / notifications | QS tile, home widget, persistent notification | **miss** — desktop window only; no tray icon | Tray icon + quick toggle, desktop notifications on block spikes |
| Localization | Weblate, many languages | **miss** — English only | i18n scaffolding (egui `rust-i18n` or similar) |

## 2. Prioritized gaps

### P0 — required for an honest "parity" claim

1. ~~**Finish proxy public-IP rotation.**~~ **Done in v0.3.0** (API routes, scheduler,
   CLI `proxy-ip|proxy-rotate|proxy-auto`, Proxy UI, tests, docs; live-verified on
   filtered Wi-Fi with distinct WARP exits).
2. ~~**Resolver capability handling (Quad9 505).**~~ **Fixed in v0.3.0** — known DoH
   providers fall back once to their DoT endpoint when DoH returns HTTP 505, cached and
   reset on config change (`dns/upstream.rs`, `tests/upstream_resilience.rs`).
3. **DNSCrypt + ODoH upstreams.** Add `dnscrypt`/`odoh` to `UpstreamConfig.kind`
   with probe support (`bypass.rs` candidates), validation, and UI/CLI options.
   DNSCrypt needs a small cert-fetch/AEAD implementation (or a vetted crate);
   ODoH needs a target+proxy pair — keep both behind capability flags in
   `features` so failure is honest.
4. ~~**Wildcard/regex + rewrite domain rules.**~~ **Done in v0.4.0** —
   `normalise_domain_rule` accepts plain/`*.domain`/`re:<regex>` (compiled via
   `regex-lite`), `domains.rewrites` answers local A/AAAA on the DNS hot path before
   block rules/upstream, exposed in API (`/api/dns/domain`, `/api/dns/rewrite`), CLI
   (`rewrite`, `unrewrite`) and DNS page UI; core/API/CLI tests added.
5. ~~**Per-app network monitor.**~~ **Done in v0.4.0** — daemon samples `/proc`
   sockets/processes every 5 s plus `RETHINK_APPS` iptables counters into a 120-sample
   ring, exposed at `GET /api/apps/usage` and rendered as a Firewall page panel with a
   live connection sparkline and per-app rows. Honest about counters vs sampled
   sockets.
6. ~~**Block QUIC (UDP/443) + IP/CIDR denylist.**~~ **Done in v0.4.0** —
   `firewall.block_quic` emits a family-appropriate UDP/443 drop so browsers fall back
   to TCP through the proxy; `firewall.ip_denylist` validates up to 512 IPv4/IPv6
   addresses/CIDRs and drops them before app policy; API/CLI/UI/tests included.

### P1 — important, differentiates the product

7. **Automation / per-network rules.** New `automation` config block (list of
   `{when: ssid|network_kind|time_window|session_locked, then: mode|policy|proxy}`),
   a daemon evaluator on the existing 1 s maintenance tick, SSID via `nmcli -t`,
   lock state via logind `LockedHint`. API `/api/automation*`, UI section.
8. **WireGuard client + split tunnel.** Integrate `wireguard-go`/kernel WG config
   import (parse `[Interface]/[Peer]`), bring the link up in a namespace or with
   policy routing, and map per-app UIDs to routes (`ip rule add uidrange`). Treat as
   an alternative to the transparent proxy, not a replacement.
9. **UDP proxying.** Add a TUN or nfqueue path for UDP/QUIC (current `proxy.rs` is
   TCP-only, documented). At minimum, block QUIC (UDP/443) so apps fall back to TCP
   when the proxy is on.
10. **Domain→IP feeding / nftables.** nftables/ipset set fed by resolved
   answer IPs (`dns/wire.rs` already extracts answers) plus user IP/CIDR lists;
   surface as a Firewall sub-section with counters.
11. **Tray icon + desktop notifications + quick toggle.** `ksni`/`tray-icon` crate,
    notify on protection change, block-rate spike, rotation result, and daemon
    disconnect. Cheap, high perceived parity.

### P2 — nice-to-have

12. Per-app DNS rules and per-app proxy/tunnel selection (needs the automation and
    routing work above).
13. In-app update check (read GitHub releases API, show version + changelog in About).
14. i18n scaffolding and translated strings (Weblate-compatible extraction).
15. Scheduled config backup + profile bundles (rotation state included).
16. Blocklist catalog expansion (many more categories, per-list domain counts,
    update timestamps, "last updated" badges).
17. DoH3/QUIC and ECH (only if the rustls stack supports it; document honestly).
18. Flathub/COSMIC Store submission and desktop-integration polish.

## 3. Honest notes / Linux constraints

- **No Android VPNService equivalent.** Android captures all traffic rootless in one
  VPN slot; Linux must use `iptables`/`nftables` REDIRECT plus `owner` match, which
  needs root or `CAP_NET_ADMIN`. Unprivileged mode is genuinely "standard (limited)":
  DNS filtering works, per-app/transparent proxy do not. The UI already says so via
  `privileged/limited/features` — keep that honesty.
- **iptables vs nftables.** Current executor shells out to `iptables`/`ip6tables`.
  Modern distros default to nftables; consider a native `nft` backend with the same
  chain names and idempotent jumps. `owner --uid-owner` exists in both.
- **Transparent proxy is TCP-only** (documented in `proxy.rs`). UDP/QUIC needs TUN
  or nfqueue; until then, block UDP/443 when proxying so browsers use TCP.
- **Metered/unmetered and screen-on/off are Android concepts.** Approximate with
  NetworkManager's metered flag and logind `LockedHint`; label them as approximations
  in the UI, not as exact Android parity.
- **Play Store app categories do not exist.** Use `.desktop` categories/`Categories=`
  or a user-defined app grouping instead.
- **Android's blocklists are cloud-side** (Play policy forbids on-device lists);
  Linux runs them locally, which is a deliberate advantage — no need to mirror the
  cloud resolver.
- **Equivalent already:** DNS block modes (4 vs Android's sinkhole/NXDOMAIN),
  per-app allow/block, DoH/DoT with bootstrap IPs, profiles import, GeoIP stats,
  config export/import, token auth, low-RAM daemon, root/limited privilege labelling.
- **Intentionally different:** DNS bypass probing (Android does not ship this),
  systemd/pkexec install model, `.deb` packaging, loopback HTTP API + web UI.
- **Assumptions:** README fetched successfully, so the Android protocol list
  (DoH/ODoH/DoT/DNSCrypt, WireGuard, SOCKS5/HTTP CONNECT, per-app conditions) is
  current. Backup granularity, widgets, notification behavior, and in-app update
  checks are marked *(assumed)* — confirm on a device before implementing.

## 4. In-progress work to align with (do not duplicate)

- **Proxy public-IP rotation — completed in v0.3.0:** API routes, scheduler tick,
  Proxy UI with interval/public-IP controls, CLI, tests, live verification on filtered Wi-Fi
  (`rethink-warp-helper` WARP exits). Rotation also adds `proxy.exempt_cidrs` for
  local tunnel helpers. No WIP remains here.
- **Full modern/materialistic UI redesign — completed in v0.3.0:** theme/surface
  redesign, responsive 360×320 → 1180×800+ tiling verified via Xephyr captures,
  near-zero idle repaint.
- **v0.4.0 parity items completed:** wildcard/regex domain rules, local DNS rewrites,
  per-app connection/process monitor, QUIC/UDP-443 blocking, IP/CIDR denylist,
  one-time root setup with persistent root-at-login and user-controlled root/user
  autostart toggles, modern bundled Inter/JetBrains Mono typography.
- **Remaining parity items:** DNSCrypt/ODoH, automation rules, tray
  icon/notifications, localization, in-app update check, per-app DNS rules,
  domain→IP feed. `docs/android-parity.md` remains the gap tracker.
- **Known bugs fixed in v0.3.0:** Quad9 DoH HTTP/1.1 505 (DoT fallback),
  `rethinkctl setup --help` executing setup, rotation dead-code warnings, proxy
  listener/upstream port collision, local tunnel helper redirect loop.
