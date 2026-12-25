# Bahurupa (Linux) — Project Status & Handoff

> **Single source of truth for what is done, what is in progress, what is broken, and what remains.**
> Update this file at the end of every work session. Last updated: **2026-12-25 (v0.7.2)**.
> Repo (local): `/home/kusal/Documents/Code_Projects/projects_opencode/spectra-linux`
> Remote: `https://github.com/kusal630/bahurupa-linux` · branch `main`
> Package: **`v0.7.2`** built locally (`dist/bahurupa_0.7.2_amd64.deb`, Debian package name kept as `rethinkd` for seamless upgrades) and published on GitHub with Linux `.deb`/tarball/SHA256SUMS, Windows x86_64 zip (+sha256), and macOS arm64/x86_64 tarballs (+sha256) from a successful Release workflow run; older releases `v0.1.0`–`v0.1.4`, `v0.2.0`, `v0.3.0`, `v0.3.1`, `v0.3.2`, `v0.4.0`, `v0.5.0`, `v0.6.0`, `v0.6.1`, `v0.6.2`, `v0.7.1` preserved, never delete. Installed on the laptop: `rethinkd 0.7.2` active and enabled as a root systemd service with protection ON, bypass active/effective (`active=true`, `configured=true`, `dns_listening=true`, `hijack_active=true`), public-IP rotation ON (50 profiles = 30 WARP + 20 Tor credential-isolated, 24 distinct public IPs observed on SNUC, 30 min interval, duplicates honestly reported).

---

## Latest session — v0.7.2 (2026-12-25): truthful bypass armed state + Windows CI release

- **Bypass status fix**: `/api/bypass` `active` and `/api/status` `bypass.enabled` now report the effective state — saved bypass flag ON, protection ON, DNS module ON, DNS listener running, and `bypass.last_selected` matching the live `dns.upstream` (`kind:url`). New fields: `configured` (raw saved flag), `dns_listening`, `hijack_active`. The native UI labels “encrypted DNS active — hijack inactive” when firewall/hijack is not active and shows Disable whenever `configured` is true.
- **Automatic disarming**: turning protection off, switching to firewall-only mode (DNS module off), or manually changing the DNS upstream while bypass is armed disarms bypass and stops/resumes bypass transport consistently (rotation paused for re-activation). No silent re-arm when protection is re-enabled.
- **Transactional activation**: `POST /api/bypass {"enabled": true}` now runs the real probe/apply path instead of flipping the flag; failed activation restores the previous bypass config. `apply_selected` rolls back config + DNS/proxy runtime if restarting DNS or the proxy fails. `bypass_disable` captures pre-disable state correctly when called via `POST /api/bypass {"enabled": false}`.
- **Flaky CI test root cause fixed**: `proxy_status()` could snapshot partial per-profile probe results while reading `profile_probe.busy = false` afterward (the v0.7.1 release workflow failed on this). Results and idle state are now published under the same lock; probe worker panics are recorded as failed probes instead of silently dropped. CI v0.7.1 Windows/macOS jobs had passed; the workflow failure was only this Linux test.
- **Tests**: `cargo test --workspace --offline` **49 passed**, 0 warnings (new `daemon_bypass_armed_only_when_actually_active` covers stale/mismatched active state, protection-off disarm, manual upstream change, firewall-only disarm, and invalid `enabled` type). `make smoke` ok, `make deb` built 0.7.2 artifacts, desktop-file and AppStream validation pass.
- **Legacy Python**: pre-existing uncommitted edits under `src/`, `tests/`, `bin/` remain untouched and excluded from commits.
- **Released/installed/verified**: commit `70a5288` pushed, tag `v0.7.2` pushed; Release workflow run **success** for all four jobs (Linux x86_64 `.deb`+tarball, Windows x86_64 zip, macOS arm64, macOS x86_64) and `Publish GitHub Release` success; GitHub release `v0.7.2` contains all 9 assets preserving older releases. Locally `dist/bahurupa_0.7.2_amd64.deb` installed on the laptop via graphical sudo prompt; `rethinkd --version` = 0.7.2, service active/enabled, `rethinkctl status` protection ON/admin mode/Cloudflare DoH/proxy on, `/api/bypass` active/configured/hijack_active all true, `rethink-app --selftest 5` connected=true version=0.7.2 errors=0 trunc=0.
- README naming explanation line removed on request; legacy Python edits untouched.

---

## 1. Mission / product goals

Bahurupa is a production-grade **all-Rust** Linux security app for this laptop (inspired by modern Android DNS firewall apps):

- System-wide DNS firewall (UDP/TCP, blocklists, per-domain rules, block modes, query log).
- Encrypted DNS: DoH + DoT with bootstrap IPs, plain/system fallback, automatic DoT fallback for Quad9-style HTTP/1.1 505.
- Per-app firewall through dedicated `iptables`/`ip6tables` chains (`owner --uid-owner`).
- Transparent outbound proxy: HTTP CONNECT / SOCKS5 + TLS-wrapped `https` / `socks5s`, with configurable redirect-exempt CIDRs so local tunnel helpers never loop.
- **Fortinet/filtered-Wi-Fi bypass**: DoH/DoT/plain probing + activation, plus verified WARP MASQUE-over-HTTP/2 helper path for SNI/category-filtered SNUC-like Wi-Fi.
- **Public-IP rotation**: manual + timed rotation through saved proxy profiles with verified exit IPs; live-verified with distinct WARP exits.
- Modern, responsive native UI (teal/dark surface redesign, 9 pages, event-driven, 360×320 → 1180×800+).
- Low resource use (~4 MB idle RSS daemon), admin privilege setup via `pkexec` + systemd service, honest limited per-user fallback, desktop launcher, `.deb`/release CI/cross-platform cfg support.
- Android parity audited in `docs/android-parity.md`; remaining gaps are backlog.

**Hard rules**

- Shipping app is 100% Rust under `crates/`; legacy Python under `src/`, `tests/`, `bin/` is reference only and must not be deleted. Working tree has pre-existing user edits under `src/`/`tests/` — **never commit them**.
- Never promise bypass of full TLS deep inspection / trusted-CA interception, default-deny egress, ECH blocking, or website WAF 403s.
- Never promise a different public IP without usable exit proxies; report real observed IP and real errors.
- No placeholder domains in UI hints/runtime data.
- Existing GitHub releases are preserved; update assets with `--clobber`, never delete older releases.

---

## 2. Current live/runtime snapshot (2026-12-25, v0.6.0)

- **Release**: Bahurupa **v0.6.0** — brand/icon refresh focused on the app's network-fencing purpose plus public-IP rotation restored and verified live. New glossy blue/cyan shield-with-fence logo (handcrafted SVG rendered to embedded 256×256 RGBA for native UI + window icon, and installed desktop/metainfo scalable icon); native refresh icon redesigned as two clean circular arrows; public-IP rotation icon redesigned as three chasing arrows. Internal binary/crate/package/service/chain/config names stay `rethinkd`, `rethinkctl`, `rethink-app`, `RETHINK_*`, `/etc/rethinkd`; visible app ID `io.github.kusal630.Bahurupa`, repo renamed to `kusal630/bahurupa-linux`.
- **Tests/artifacts**: `cargo test --workspace --offline` **47 passed** (core 3 unit + 18 integration incl. firewall readiness/cleanup/rotation, upstream 5, selftest 3, CLI 4, daemon unit 1, daemon API 13) after making CLI fixture proxy port collision-proof; 0 warnings; `make smoke` ok; `make deb` produces `dist/bahurupa_0.6.0_amd64.deb`, `dist/bahurupa_0.6.0_linux_amd64.tar.gz`, `SHA256SUMS.txt`; desktop-file and AppStream validation pass.
- **Laptop state**: **`rethinkd 0.6.0` installed** from `dist/bahurupa_0.6.0_amd64.deb` via graphical sudo/polkit prompt, root `rethinkd.service` **active and enabled**, protection **ON**, administrator mode (firewall + port 53 hijack active), DNS `127.0.0.42:53`/`127.0.0.1:5300`, API `127.0.0.1:8777`. `rethink-app --selftest 5` reports `connected=true version=0.6.0 protected=true ... errors=0 trunc=0`. **Public-IP rotation enabled**: 12 WARP MASQUE profiles installed (`rethink-warp-helper install --accept-tos --backend warp --warp-count 12`, user services `rethink-warp-01..12` active + network-change timer), imported into daemon, proxy ON, auto-rotation every 30 min; manual rotation verified live `WARP-01` → `WARP-02` changing public IP `104.28.225.171` → `104.28.225.172` while HTTPS stayed HTTP 200. Root config `/etc/rethinkd/config.json` saved with profiles + rotation; desktop/metainfo/icon installed under `io.github.kusal630.Bahurupa`.
- **Legacy Python edits** under `src/`, `tests/`, `bin/` remain untouched and uncommitted.

---

## 3. Fortinet / filtered-Wi-Fi bypass — verified answer on SNUC (v0.3.0)

| Mechanism | Result on SNUC |
| --- | --- |
| Direct traffic (root-exempt baseline) | Netflix, Instagram, Twitch, Pornhub time out; Wikipedia/Reddit/YouTube reachable → category/SNI-level filtering, not total outage. |
| TCP/443 DoH (Cloudflare/Google/AdGuard/Quad9) | Probe earlier showed Cloudflare DoH working, Google/Quad9 blocked; Cloudflare DoH selected and installed; Quad9 DoH HTTP 505 handled via DoT fallback. |
| TLS ClientHello fragmentation (split/half/chunk/record) | Timed out/reset; FortiGate reassembled or matched beyond first packet. |
| Decoy SNI / Tor / obfs4 / public SOCKS5 scans / WARP WireGuard | Not reliable (cert mismatch, circuit resets, few usable exits, WireGuard handshake but no data). |
| **Cloudflare WARP MASQUE over HTTP/2 (TCP/443)** | **Worked.** `usque 5.0.0` (MIT) on 18081/18082, endpoints `162.159.198.2` / `162.159.199.2`, distinct exits `104.28.225.172` / `104.28.225.171`. Plain user `curl` (no proxy flags) reached Netflix 302, Instagram 200, Twitch 200, Pornhub 302, Wikipedia 301, Reddit 200, YouTube 200, GitHub 200, X 200, Discord 200, etc.; site WAF 403s (bet365, claude.ai) are site decisions, not tunnel failure. |
| Timed + manual public-IP rotation | Verified changing IP on demand and automatically (20 s test fired after ~18 s; production restored to 300 s); Netflix still 302 after rotation. |
| Redirect-exempt CIDRs | Fixed a real loop: `RETHINK_PROXY` had intercepted helper TCP/443 to WARP endpoints. Defaults `162.159.192.0/20`, `188.114.96.0/22`, `2606:4700:103::/48` emitted as `RETURN` before `REDIRECT` per family; live `iptables -t nat -S RETHINK_PROXY` confirms the rules. |

**Honest limits (documented in README/docs/UI):** cannot defeat full TLS deep inspection with a trusted CA, default-deny egress blocking Cloudflare/WARP, active WARP blocklisting, ECH stripping/blocking, or UDP-only traffic (transparent proxy relays TCP; browsers fall back when QUIC blocked). Some sites return their own 403/WAF/CAPTCHA. External `usque` helper is Linux x86_64 and downloaded on explicit install (`--accept-tos`), not embedded.

---

## 4. Completed and verified (v0.3.0)

### Core daemon/data plane (`crates/rethink-core`, `crates/rethinkd`)
- [x] Config (typed, atomic JSON 0640, token 0640, import validation), `ProxyConfig::exempt_cidrs` with `normalize_cidr`/validation, `ProxyRotationConfig`, activity ring/log/stats, GeoIP lazy range tables, client API helper.
- [x] DNS wire/server: UDP+TCP, worker queue, hooks, all 4 block modes (`sinkhole|nxdomain|servfail|refused`).
- [x] Upstreams: `system` (filters loopback, uses systemd-resolved uplinks), `plain`, `DoH` (bootstrap IPs, HTTP/1.1 over rustls), `DoT`, probes; **DoH HTTP 505 auto-fallback to DoT** for known providers (Quad9 etc.), cached per config; unknown hosts never auto-fallback.
- [x] Blocklists: built-in categories + seeds, hosts/domains/dnsmasq/adblock parsing, custom URL lists, cache, walk-up matching, IPv6 hosts fix.
- [x] Firewall: pure rule generators + iptables/ip6tables executor, dry-run, counters, `/proc` app discovery; `RETHINK_APPS`/`RETHINK_DNS`/`RETHINK_PROXY`, `proxy.exempt_cidrs` RETURN rules before REDIRECT by family, own-UID exempt, idempotent jumps, `protected=false` removes jumps only.
- [x] Transparent proxy: dedicated listener port default **18080** (never collides with upstream port/Tor), `SO_ORIGINAL_DST`, SNI peek, HTTP CONNECT / SOCKS5 / TLS-wrapped `https`/`socks5s`, LAN/domain bypass, two-way relay, profiles import/use/remove/test, bulk import, no password leak.
- [x] Public-IP rotation: `parse_public_ip`/`is_public_ip`, direct + via-proxy IP fetch (http/socks5/https/socks5s), `check_public_ip`, `configure_rotation`, `rotate_proxy_now` (round-robin, verifies exit IP before applying, skips dead/same-IP profiles, keeps old proxy on all-fail, 20 s budget), `rotation_tick` scheduler from maintenance loop; API `GET/POST /api/proxy/public-ip`, `POST /api/proxy/rotate`, `POST /api/proxy/rotation`, `POST /api/proxy` exempt_cidrs validation; cached `rotation.last_ip` surfaced after restart.
- [x] Fortinet bypass: endpoint candidates, probe report, selection, activate/disable/update; API + CLI + native UI + web UI.
- [x] HTTP API v0.3 (all routes in `docs/api.md`, token/cookie auth, 400/404/500 JSON) + embedded web UI assets (no CDN).
- [x] Privilege model: `rethinkd --install-system --enable`, per-user autostart fallback, honest standard/limited status fields; root config `/etc/rethinkd` group-readable for desktop app; package unit runs `/usr/bin/rethinkd`.
- [x] Low-resource tuning: small DNS worker pool, 250 ms UDP timeout, blocking listeners with wake-on-shutdown, 1000 ms maintenance tick, event-driven GUI polling, lazy GeoIP.

### Native UI (`crates/rethink-app`, eframe/egui 0.31)
- [x] 9 pages: Home, Firewall, DNS & Blocklists, Fortinet Bypass, Proxy, Logs & Activity, Statistics, Configure, About.
- [x] Modern teal/dark redesign (`theme.rs`, `app.rs`, `state.rs`, `icons.rs`): new color/typography/elevation system, real hand-drawn vector icons, custom-painted pills/cards/metrics/charts, responsive grids reflow 4/2/1, sidebar collapse to compact tabs under 900×640, inline header at ≥820 content width.
- [x] Proxy page: public IP, manual Rotate, timed rotation controls, profiles/import/toggle, Redirect-exempt CIDRs field; worker `ctx.request_repaint()` on every action/result; no idle repaint loop.
- [x] Headless `--selftest [secs]` (no foreground window) and `--ui`; `--size` support; verified with Xephyr screenshots at 360×320, 900×700, 1180×800 (and 1180×1400) — no clipping/overlap.

### CLI (`crates/rethinkctl`)
- [x] Full parity + `bypass status|on|off|probe|activate|set`, `proxy` set/on/off/import/use/remove/test, `proxy-ip [--direct]`, `proxy-rotate`, `proxy-auto on|off|status [--every-min N|--every-sec N]`, `setup`, `autostart`, token rotation.
- [x] Fixed `setup --help`/`autostart --help` (no side effects).

### Packaging / release / CI
- [x] `packaging/rethink-warp-helper`: pinned `usque 5.0.0` download with SHA-256 check, `--accept-tos`, two WARP enrollments, distinct endpoints, two user systemd services, port file, `status`/`uninstall`, prints rethinkctl setup; installed by `.deb` (`/usr/bin/rethink-warp-helper`). `bash -n` passes and status/rewrite/restart flow tested.
- [x] Makefile, `packaging/smoke.sh` (no Python), systemd unit with capabilities, `.deb` builder installs desktop/metainfo/icons/helper and refreshed caches; AppStream + desktop-file validation passed.
- [x] `v0.3.0` version bump across VERSION, Cargo workspace/lock, tests, docs, README, AGENTS, metainfo release notes.
- [x] GitHub Actions workflow for Linux/Windows x86_64/macOS on tags or manual dispatch (YAML validated; only Linux built locally).
- [x] Laptop package state aligned to `rethinkd 0.3.0` via `.deb`; official package unit active; root config preserved (protected=true, WARP profiles, rotation 300 s, exempt_cidrs).
- [ ] Windows/macOS actual compilation not verified locally.
- [ ] Flathub / COSMIC Store submission requires external accounts; manifest exists only.
- [ ] Interactive GUI on real display not exercised by agent (Xephyr/headless only).

---

## 5. In progress / remaining work

- [ ] Commit v0.3.0 Rust/CI/packaging/docs/status changes (exclude legacy `src/`/`tests/`), push `main`, publish GitHub release `v0.3.0` with `.deb`, `.tar.gz`, `SHA256SUMS.txt` (preserve older releases).
- [ ] Optional: run GitHub Actions manual/release build to verify Windows/macOS jobs on CI runners.
- [ ] Real-display GUI interactive check by user; polish any visual issues found.
- [ ] Continue Android parity backlog (docs/android-parity.md): DNSCrypt/ODoH, wildcard/regex/rewrite domain rules, per-app network monitor, automation/SSID profiles, tray icon/live notifications, localization, in-app update check.
- [ ] Optional hardening: HTTPS public-IP echo through proxy, rotation event logging in activity, backoff on all-fail, async rotation to avoid blocking 20 s worst-case on shutdown.

---

## 6. Known bugs / issues

1. ~~Quad9 DoH HTTP/1.1 505~~ — fixed with DoT fallback (tests in `upstream_resilience.rs`). Full HTTP/2 DoH still not implemented.
2. ~~`rethinkctl setup --help` executed setup~~ — fixed.
3. ~~Rotation WIP dead code / warnings~~ — fixed; zero warnings.
4. ~~Local tunnel helper redirect loop on `RETHINK_PROXY`~~ — fixed with `proxy.exempt_cidrs` defaults + validation/tests.
5. ~~Proxy listener/upstream port collision~~ — fixed dedicated default 18080 unless configured.
6. Live root state drift (previously unprotected/broken upstream): currently verified protected with Cloudflare DoH; keep an eye on DNS upstream failure surfacing.
7. ~~`/api/bypass` reported armed from a stale flag / `disable` rescued state incorrectly~~ — fixed in v0.7.2 (effective-state `active`, automatic disarming, transactional activation, full disable path).
8. Legacy Python edits under `src/`/`tests/` remain uncommitted user work — never include in Rust commits.
9. Public-IP echo via proxy prefers direct HTTPS (`api.ipify.org`) through configured proxy type; rotation verification uses proxy tunnels. Documented limits.
10. Rotation is synchronous inside maintenance loop (bounded ~20 s worst case); SIGTERM during in-flight rotation can be delayed.

---

## 7. Backlog / hardening

- Rotation: HTTPS echo via tunnel where possible, user-selected/health-checked pool, backoff on all-fail, log events in activity feed, expose cached/error details more prominently in web UI too.
- UI: light/true-black/auto theme polish, accessible focus/keyboard, subtler transitions, vector icon completeness review.
- IPv6 firewall/hijack live verification (rule generation exists; live ip6tables test pending).
- Windows/macOS CI verification; Flathub/COSMIC Store submission; real-display GUI check.
- Expand e2e script to include rotation + new UI fields; publish release notes.
- Optional: WARP helper integration beyond Linux x86_64 or Rust-native MASQUE/tunnel manager.

---

## 8. Reproduce / verify commands

```bash
# tests / smoke / package
cargo test --workspace --offline          # 35 passed
make smoke                                # dry-run daemon + API + CLI + selftest
make deb                                  # dist/rethinkd_0.3.0_amd64.deb + tar.gz + SHA256SUMS
bash -n packaging/rethink-warp-helper packaging/smoke.sh packaging/build-deb.sh
appstreamcli validate packaging/io.github.kusal630.Bahurupa.metainfo.xml
appstreamcli validate --pedantic packaging/io.github.kusal630.Bahurupa.metainfo.xml

# live laptop service
systemctl status rethinkd
rethinkctl status
rethinkctl proxy | jq '{enabled,public_ip,rotation,exempt_cidrs}'
rethinkctl proxy-rotate
rethinkctl proxy-auto status
rethink-warp-helper status
curl -sS https://api.ipify.org; echo
curl -sS -o /dev/null -w 'netflix %{http_code}\n' https://www.netflix.com

# WARP helper fresh install (user)
rethink-warp-helper install --accept-tos
sudo loginctl enable-linger "$USER"
rethink-warp-helper status

# UI screenshots via Xephyr (host DISPLAY=:1)
DISPLAY=:1 Xephyr :96 -screen 900x700 -ac -noreset &
env -u WAYLAND_DISPLAY DISPLAY=:96 LIBGL_ALWAYS_SOFTWARE=1 RETHINK_CONFIG=/etc/rethinkd/config.json \
  /usr/bin/rethink-app --size 900x700 --page proxy &
DISPLAY=:96 import -window root shot.png

# release
gh release view v0.3.0
maintain old releases untouched
```

Runtime paths: root config `/etc/rethinkd/config.json` (0640 root:kusal), token `/etc/rethinkd/token` (0640), API `127.0.0.1:8777`; default non-root config `~/.config/rethinkd/config.json`; WARP helper data `~/.local/share/rethink-warp` + `~/.config/systemd/user/rethink-warp-{a,b}.service`.

---

## 9. Architecture / key file map

```
crates/rethink-core/src/
  config.rs        ConfigData, ProxyConfig (+ exempt_cidrs, listen_port 18080), ProxyProfile, ProxyRotationConfig, persistence/import
  proxy.rs         handshake/relay/dial_via_proxy/verify_tunnel, parse_proxies, public-IP helpers
  http_client.rs   blocking HTTP/1.1 over TCP/rustls, bootstrap IPs, parse_response
  firewall.rs      pure rules incl. exempt_cidrs RETURN, normalize_cidr, iptables/ip6tables apply
  dns/{wire,upstream,server}.rs   upstream DoH/DoT/plain/system + 505 fallback
  blocklists.rs, bypass.rs, geo.rs, activity.rs, client.rs, util.rs
crates/rethinkd/src/
  main.rs          args, install flags, maintenance loop (rotation_tick)
  daemon.rs        state, DNS/firewall/proxy/bypass/rotation logic, status JSON (cached IP fallback)
  api.rs           HTTP routes/auth/embedded web UI (rotation, proxy exempt_cidrs)
  install.rs       system/user service/autostart installers
crates/rethinkctl/src/main.rs   CLI parity + proxy-ip/rotate/auto
crates/rethink-app/src/
  app.rs           egui app + 9 pages (Proxy page rotation + exempt CIDRs field)
  state.rs         background poller/worker, snapshot, selftest helpers, request_repaint
  theme.rs, icons.rs, main.rs
crates/*/tests/*   core.rs (16), upstream_resilience.rs (5), daemon api.rs (6), daemon unit (1), cli.rs (4), selftest.rs (3)
docs/api.md, docs/research-fortinet-bypass.md, docs/fortinet-bypass-v2.md, docs/android-parity.md
packaging/rethink-warp-helper, build-deb.sh, smoke.sh, flatpak/, icons/, desktop, metainfo
systemd/rethinkd.service, .github/workflows/release.yml, Makefile
README.md, AGENTS.md, PROJECT_STATUS.md (this file)
```

---

## 10. Change log (append-only)

- **2026-12-24 (v0.3.1)** — Fixed public-IP rotation on Fortinet/filtered Wi-Fi:
  - `rethinkd`: rotation skips sibling profiles sharing an endpoint after the first transport failure (20 blocked Tor profiles no longer burn the 20 s budget); clear timeout errors and `is_transport_proxy_error` classification in `proxy.rs`; tests added (40 pass total).
  - `rethink-warp-helper`: combined WARP+Tor pool (`--backend both`, 9 WARP + 20 Tor), `auto` keeps both with `--accept-tos`, verified default usque DNS flags, post-install probe retry, and `rethink-warp-network.timer` (route fingerprint restart + per-slot health restart). Fixed stale WARP sockets after Wi-Fi changes and two hanging WARP slots.
  - Live state: installed 0.3.1 `.deb`, restored Cloudflare DoH (Quad9 is blocked on SNUC), imported combined pool, active WARP-07, rotation verified changing public IP with Netflix 302 and selftest errors=0.
  - Not yet verified live after final helper change: SNUC switch; GitHub 0.3.1 release/commit not published yet.

- **2026-12-22 14:55 IST** — Created this status/handoff file. Verified live bypass on network `001` after fixing broken Quad9 DoH upstream; recorded SNUC encrypted-DNS probe results. Rotation WIP, UI redesign pending, tests 21 pass.
- **2026-12-24** — **v0.3.0 shipped state**:
  - Completed and live-verified rotation (API routes, scheduler, CLI `proxy-ip|proxy-rotate|proxy-auto`, Proxy UI, tests); verified on network `001` with Tor exits and on SNUC with distinct exits. Dedicated proxy listener port fixed at 18080.
  - Solved SNUC Fortinet bypass for TCP web traffic with Cloudflare WARP MASQUE over HTTP/2 (`usque 5.0.0` user services 18081/18082, endpoints `162.159.198.2`/`162.159.199.2`, exits `.172`/`.171`). Plain `curl` reached every tested site; direct root baseline blocked Netflix/Instagram/Twitch/Pornhub; timed 20 s test and manual rotation changed IP with Netflix still 302 (restored 300 s).
  - Added `proxy.exempt_cidrs` (defaults WARP ranges) RETURN rules before REDIRECT to fix helper loop; validation + API + pure-rule tests + live iptables verification.
  - Added `packaging/rethink-warp-helper` (SHA-256 pinned `usque`, `--accept-tos`, two user services, status/uninstall), installed by `.deb`.
  - Modern UI redesign verified via Xephyr (360×320, 900×700, 1180×800, 1180×1400); added cached public-IP fallback after daemon restart; Proxy page shows rotation + Redirect-exempt CIDRs.
  - Version bumped to 0.3.0 everywhere; docs (`README`, `AGENTS`, `docs/api.md`, `docs/fortinet-bypass-v2.md`, `docs/android-parity.md`) updated; `make smoke`/`make deb` passed (35 tests, 0 warnings); `.deb` 0.3.0 installed over old 0.1.3 package state; official `/usr/lib/systemd/system/rethinkd.service` active running `/usr/bin/rethinkd` 0.3.0 with protected=true, WARP-A/B profiles, rotation 300 s.
  - Remaining: commit/push non-legacy files and publish `v0.3.0` GitHub release preserving older releases; optional CI cross-platform run and real-display GUI check; parity backlog.

- **2026-12-24 (v0.3.2)** — Blocklists/presets, WireGuard auto-import, expanded WARP pool, cooldown release:
  - **Blocklists**: descriptions for all categories; 8 preset lists (HaGeZi PRO/TIF/NSFW/Social/Gambling mini, Phishing Army, OISD Big, StevenBlack Fake News) with one-click Add/Remove/toggle; custom parser auto-detects hosts/domain/dnsmasq/wildcard/Adblock + duplicate URL reuse + custom names; missing categories/custom lists auto-fetched at startup and when enabled empty; background refresh API; UI updates and tests. Live categories populated (ads 91,973; adult 76,838; malware 8,140; tracking 4,283).
  - **WireGuard**: Rust import parser/sanitized 0600 storage/wireproxy helper manager; `.deb` bundles pinned wireproxy v1.1.3 at `/usr/lib/rethinkd/wireproxy`; auto-install via `POST /api/proxy/wireguard/helper` and on import/activate; app shows helper install button without terminal steps; test Proton-style config import passed (key not leaked). Tested live helper endpoint: ready v1.1.3; activation UDP-blocked behavior honest.
  - **WARP pool**: 19 WARP slots on 18081..18099 + 20 Tor profiles imported (39 total); SNUC yields 4 distinct WARP public IPs (`104.28.193.171/.172`, `104.28.225.171/.172`) despite 19 slots; duplicate IPs honestly reported. Rotation fallback reuses least-recently-used distinct IP when all reachable distinct IPs in cooldown (`reused:true`); verified live rotation changed active WARP-07 → WARP-10 and IP `.171` → `.172`.
  - **Cooldown release**: `POST /api/proxy/rotation/release` with `ip`/`profile`/`profile_key`/`index`/`all` and optional `use`; Proxy UI per-row **Use again** / **Clear cooldown** + **Clear all cooldowns**; CLI `proxy-release <ip|profile> [--use] | --all`; API/CLI tests added.
  - Version 0.3.2; `cargo test --workspace --offline` 44 pass; `make smoke` ok; `make deb` built `.deb`/tar.gz/SHA256SUMS. Docs README/API/AGENTS/PROJECT_STATUS/metainfo updated. Legacy Python edits remain uncommitted.
  - Committed non-legacy files on `main` (`703e25c`), pushed, tagged `v0.3.2`; GitHub release v0.3.2 published with Linux deb/tar/SHA256 while preserving all older releases. Earlier 0.3.2 build is installed live (protected, Cloudflare DoH, 39 profiles, wireproxy v1.1.3 ready); final rebuild with cooldown release is packaged/published, local install awaits admin approval (no polkit agent running).
  - Remaining: run `sudo dpkg -i dist/rethinkd_0.3.2_amd64.deb` (or approve polkit) to put final cooldown-release UI/API/CLI on laptop; Windows/macOS CI artifacts not built locally.


- **2026-12-24 (v0.4.0)** — One-time root setup + persistent root-at-login + user-controlled autostart toggles, modern Inter/JetBrains Mono typography, remaining Android-parity work:
  - **Root lifecycle**: first launch stores the administrator decision per user in `~/.config/rethinkd/ui-state.json` (`root_prompt: granted|declined`), so the pkexec prompt is shown once and never repeated automatically at login. Once granted, `rethinkd.service` runs as root and starts at every boot. Declining starts standard limited mode directly. Configure page gained **Root service & start at login** with root service repair/start, root boot-autostart toggle and standard-mode user login-autostart toggle; sidebar confusing "Administrator mode"/"Standard mode (limited)" label removed. API `GET /api/service`, `POST /api/service/autostart`; daemon flag `--service-autostart on|off|status`; CLI `rethinkctl root-autostart on|off|status`; status includes `service`; disabling boot autostart leaves the running daemon protected.
  - **UI modernization**: bundled Inter Regular/Medium/SemiBold + JetBrains Mono (licenses included) under `crates/rethink-app/assets/fonts`, registered via `theme::install_fonts`, refined palette/spacing/radii; verified via Xephyr screenshots at 1180x800 (Home, Configure, Firewall, DNS pages). Fonts embedded, no external assets.
  - **Android parity**: wildcard (`*.domain`) and regex (`re:<pattern>`, regex-lite) per-domain block/allow rules; local DNS A/AAAA rewrites for exact/wildcard domains (DNS hot path before blocks/upstream, API `/api/dns/rewrite`, CLI `rewrite`/`unrewrite`, DNS page UI); firewall QUIC/UDP-443 block and IPv4/IPv6 destination denylist (`POST /api/firewall`, CLI `quic`/`ipblock`, Firewall UI); per-app connection/process usage monitor sampled every 5 s into a 120-sample ring (`GET /api/apps/usage`, CLI `app usage`, Firewall UI sparkline + rows; honest about iptables packet/byte counters vs sampled sockets).
  - Version bumped to **0.4.0** (VERSION, Cargo workspace/lock, tests, README, docs/api.md v0.4, docs/android-parity.md, AGENTS.md, metainfo 0.4.0 release preserving 0.3.2 and earlier). `cargo test --workspace --offline` 45 pass, 0 warnings; `make smoke`, `make deb`, metadata validation and release packaging verified; GitHub release `v0.4.0` published preserving all older releases. Legacy Python edits under `src/`/`tests/`/`bin/` remain untouched and uncommitted.

- **2026-12-25 (v0.5.0)** — **Networking lifecycle safety + Bahurupa rebrand**:
  - **Firewall/listener ordering**: `crates/rethink-core/src/firewall.rs` tracks DNS/proxy listener readiness and omits redirects for listeners that are not bound; `apply()` is transactional with rollback via `clear_unlocked()`; `clear()` removes jumps, flushes and deletes own chains, and tolerates missing chains. `crates/rethinkd/src/daemon.rs` binds DNS and transparent proxy strictly before applying firewall, sets listener readiness, rolls back firewall on apply failure, makes `shutdown()` idempotent and firewall-first, and propagates runtime apply errors. `crates/rethinkd/src/main.rs` binds the API before installing firewall, prints actionable bind-conflict errors (DNS/proxy/API), acquires a per-config instance lock (`crates/rethinkd/src/lock.rs`, Unix `flock` with PID message) before clearing stale rules, and adds `rethinkd --cleanup [--dry-run]` (exits 0 with "firewall left untouched" when another instance owns the lock).
  - **Service/package cleanup**: generated and packaged systemd units add `ExecStopPost=/usr/bin/rethinkd --cleanup --config ...` and `TimeoutStopSec=15`; `.deb` postinst/prerm/postrm clear rethinkd jumps/chains on install, upgrade, remove and purge with an iptables/ip6tables fallback; `install.rs` verifies service start/restart stays active and diagnoses failures.
  - **GUI lifecycle**: `crates/rethink-app/src/app.rs` root start/repair verifies the service remains active, falls back to standard mode with recorded decision, logs standard daemon stderr to `~/.config/rethinkd/daemon.log`, detects immediate exits and surfaces the real error tail in the offline banner.
  - **Rebrand**: visible app name **Bahurupa**, app ID `io.github.kusal630.Bahurupa`, repo `bahurupa-linux`; renamed desktop/metainfo/flatpak/icon files; new glossy prism-and-spectrum SVG in `packaging/icons/` and embedded `crates/rethinkd/assets/logo.svg`; native procedural prism icon/window icon in `crates/rethink-app/src/icons.rs` and `draw_brand_logo` in sidebar/compact/About; embedded legacy web UI strings rebranded at serve time in `api.rs` without touching `src/`; docs/README/metainfo updated, metainfo keeps 0.4.0 and older release entries.
  - Version **0.5.0** in VERSION/Cargo workspace+lock/tests/docs/metainfo; release artifacts renamed `bahurupa_*` while Debian control `Package:` stays `rethinkd` so existing installs upgrade cleanly. Legacy Python edits untouched/uncommitted.

- **2026-12-25 (v0.6.0)** — **Bahurupa identity refresh + live public-IP rotation**:
  - **Brand/logo**: superseded the initial prism with a handcrafted, colorful glossy blue/cyan **shield-and-fence** logo (`packaging/icons/io.github.kusal630.Bahurupa.svg`, copied to `crates/rethinkd/assets/logo.svg`); rendered 256×256 RGBA (`crates/rethink-app/assets/logo-256.png`/`.rgba`) is embedded in the native UI (`icons::brand_image`/`draw_brand_logo`) and used as the window/task icon (`window_icon()`); `.deb` installs the updated icon/desktop/AppStream metadata under `io.github.kusal630.Bahurupa`. (Image-generation tool was unavailable due to provider balance, so the logo was authored as SVG and rendered locally with cairosvg/ImageMagick; inspected via Xephyr captures at 1180×800.)
  - **Icons**: `Icon::Refresh` redrawn as two clean clockwise circular arrows with crisp triangular arrowheads (classic sync glyph); `Icon::Rotate` redrawn as three chasing arrows to distinguish public-IP/exit rotation from refresh. Verified in Xephyr Proxy/topbar captures.
  - **Public-IP rotation repaired and enabled live**: repaired the stale `~/.local/share/rethink-warp` helper installation (pinned `usque` + enrolled WARP configs, `chmod 600`), ran `packaging/rethink-warp-helper install --accept-tos --backend warp --warp-count 12` → 12 active WARP MASQUE user services `rethink-warp-01..12` (ports 18081..18092) plus `rethink-warp-network.timer`; imported all 12 profiles (`rethinkctl proxy-import --replace`), enabled proxy (`rethinkctl proxy-on`) and timed auto-rotation (`rethinkctl proxy-auto on --every-min 30`). Manual `rethinkctl proxy-rotate` verified `WARP-01` → `WARP-02` with public IP `104.28.225.171` → `104.28.225.172` and HTTPS still HTTP 200; `/api/proxy`/`rethinkctl proxy-auto status` report rotation ON, interval 30 min, 12 profiles. (On the current SNUC network 12 WARP slots map to 4 distinct observed exits; rotation skips dead/duplicate IPs and reports honestly.)
  - **Tests/docs/packaging**: version bumped to **0.6.0** (VERSION, Cargo workspace+lock, tests, README, docs/api.md, docs/android-parity.md, metainfo with 0.6.0 release notes preserving 0.5.0 and older). CLI test fixture now picks a free `proxy.local_port` so tests pass while a live daemon is using port 18080. `cargo test --workspace --offline` 47 pass, 0 warnings; `make smoke`, `make deb`, desktop-file-validate and appstreamcli validate pass. Installed `dist/bahurupa_0.6.0_amd64.deb` on the laptop via graphical sudo prompt; `rethinkd.service` active/enabled, protection ON, `rethink-app --selftest 5` reports version 0.6.0 errors=0.
  - **Repo/release**: GitHub repo renamed `kusal630/bahurupa-linux` (origin updated), commit/tag `v0.6.0` pushed and GitHub release `v0.6.0` published with `bahurupa_0.6.0_amd64.deb`, `bahurupa_0.6.0_linux_amd64.tar.gz`, `SHA256SUMS.txt`, preserving all older releases. Legacy Python edits under `src/`/`tests/`/`bin/` remain untouched/uncommitted.


- **2026-12-25 (v0.6.1)** — Logs/DNS consistency, strict fresh-IP rotation, adult/DoH bypass, world maps, nav icons, 50-slot WARP pool:
  - Logs/Activity now use daemon-wide counters; retained `blocked_log`/`blocked_events`, system mode events, firewall-drop activity; Logs page has inline mode selector/banner and independent scroll areas.
  - Browser DoH/QUIC bypass: SNI + HTTP `Host` blocklist checks in transparent proxy and UDP/443 drop while proxy is active (verified live with curl `--doh-url`); honest limits remain for full TLS inspection/default-deny egress.
  - Strict rotation (`rotate_proxy_inner`): rejects current IP, cooldown IPs and cooldown profiles; never falls back to reused IPs, fails honestly with `no fresh public IP available`; explicit cooldown release controls remain.
  - Per-profile observed public IP cache + bounded parallel probe (`POST /api/proxy/profiles/refresh`, CLI `rethinkctl proxy-check-ips`, Proxy UI auto-check + per-profile IP and duplicate/shared-IP badges); `exit_ips` summary reports distinct/duplicate groups honestly.
  - Stats page: contacted-country heat world map plus classic map below existing GeoIP pills/country/ASN lists (`crates/rethink-app/src/worldmap.rs`, cached textures); modern duotone navigation icons in `icons.rs`.
  - WARP pool expanded to **50 slots** (`rethink-warp-helper install --accept-tos --backend warp --warp-count 50`, ports 18081..18130) and imported live; SNUC exposes **5 distinct public IPs** (`104.28.225.171/.172`, `104.28.193.171/.172`, `104.28.252.175`) among 50 slots. Tor is blocked on SNUC; strict rotation only switches while a fresh distinct IP exists.
  - Tests: 14 daemon API tests (incl. profile-probe duplicate/distinct detection), 4 CLI tests, 3 selftest, 18 core integration + 3 unit, 5 upstream — 0 warnings. `make smoke`, `make deb` (`.deb` 7.9 MB), desktop/AppStream validation pass. Installed `bahurupa_0.6.1_amd64.deb` live; root service active/enabled, protection ON, 50 profiles, Cloudflare DoH, strict rotation live-verified (success then honest exhaustion), selftest 0.6.1 errors=0. UI inspected via Xephyr captures (1180×800 maps/proxy). Legacy Python edits untouched/uncommitted.


### 2026-12-25 v0.6.1 addendum — 24 distinct exits via Tor-over-bypass

- On SNUC, Tor is reachable when its outbound TCP is carried by the existing transparent proxy/Fortinet-bypass path (root daemon proxy + WARP): `curl --socks5-hostname 127.0.0.1:9050 https://api.ipify.org` returns Tor exit IPs. Tor's `IsolateSOCKSAuth` lets each saved SOCKS profile use distinct credentials (`socks5://torN:isolate@127.0.0.1:9050#Tor-N`) to obtain a distinct exit concurrently.
- Live pool with max 50 profiles: 30 WARP slots (`WARP-01..30`, ports 18081..18110; 20 extra WARP user units 31..50 disabled) + 20 Tor credential-isolated profiles (`Tor-01..20`, sharing the single low-RAM Tor daemon) => **50 saved profiles, 24 distinct public IPs, 0 failed** (`rethinkctl proxy-check-ips`), imported into root `/etc/rethinkd/config.json`, protection ON, proxy ON, auto-rotation every 30 min. WARP slots still share Cloudflare IPs and are reported as duplicates honestly.


- **2026-12-25 (v0.6.2)** — UI readability, single map, blocking restore & privacy docs:
  - **Blocking restored/verified:** the adult category had become disabled in root config (previous config restore), so only ads/malware/tracking were active and background lookups produced 0 blocks; enabled `adult` live (`POST /api/blocklists`), verified UDP DNS blocks for `pornhub.com`/`xvideos.com` (adult) and `doubleclick.net`/`googleadservices.com` (ads) returning 0.0.0.0 and logged as blocked; `example.com` resolves normally. Daemon counters reset on restart (explains lost prior 43 count).
  - **Statistics:** removed duplicate Classic map; kept the single Modern heat map with explicit legend (`No contacts`, `Fewer contacts → More contacts`, numeric `1 → max` address range) and clearer caption. Removed unused classic texture fields.
  - **Logs:** compact row margins/spacing and taller minimum scroll viewports (activity 220–300px, DNS 240–360px) so 3–4+ rows are visible at once while feeds stay independently scrollable.
  - **Icons/logo:** redesigned Home nav icon (rounded roof, window, door, baseline) and refreshed release notes/metainfo; docs describe the honest privacy model and leak vectors.
  - Version 0.6.2 across VERSION/Cargo/lock/tests/docs/metainfo; `make deb`, install live, selftest, push/tag and GitHub release preserving older releases; legacy Python edits untouched.

- **2026-12-25 (v0.7.1) — Bahurupa rename, new logo and supplied nav icons:**
  - Renamed visible app/product from NetFence to **Bahurupa** (Sanskrit “many forms” — many protection forms and many rotating public-IP exit forms): app title/window class/AppStream/desktop/flatpak ID `io.github.kusal630.Bahurupa`, desktop/metainfo/icon filenames, launcher text, web-UI brand substitution, docs, repo URLs and release asset names (`bahurupa_<ver>_*`). Internal binary/crate/service/package names (`rethinkd`, `rethinkctl`, `rethink-app`, `rethinkd.service`, Debian package `rethinkd`, `RETHINK_*` chains) kept for seamless upgrade compatibility.
  - New app logo from supplied `bahurupa-icon.svg` rendered to 256×256 RGBA for embedded UI/window icon and packaged SVG; supplied 9 nav SVG icons implemented as exact vector strokes in `icons.rs` (Home, Firewall, DNS/Blocklists, Fortinet Bypass, Proxy, Logs/Activity, Statistics, Configure, About).
  - GitHub repository renamed `kusal630/bahurupa-linux`; v0.7.1 built/installed/pushed/tagged/released; legacy Python edits untouched.

- **2026-12-25 (v0.7.1) — app icon rasterization fix, reliable Tor rotation, 2.5 h cooldown cap:**
  - Fixed embedded app/window logo: ImageMagick's SVG renderer dropped the radial-gradient background (black blob); re-rendered `logo-256.png/rgba` with `rsvg-convert` (correct dark navy/gold Bahurupa icon) and rebuilt/installed the `.deb`.
  - Fixed intermittent `IP check failed ... socks5://127.0.0.1:9050 ... timed out` when rotating/checking while a Tor profile is active: configured system Tor with `Socks5Proxy 127.0.0.1:18081` (local WARP MASQUE exit) so Tor egress uses loopback WARP directly instead of looping through the transparent proxy; verified activating Tor-01 as transparent upstream serves HTTPS 200 and rotation Tor-01 -> Tor-03 changes public IP cleanly. Raised public-IP check timeout to 12 s, Tor/loopback candidate budget to 8 s, rotation total budget to 40 s, background exit probes to 8 s; documented the setup in helper/README.
  - Cooldown capped at 2.5 hours (`rotation_cooldown_secs` MAX=150 min) and API/UI `cycle_secs` now shows that capped cycle instead of the 25-hour `interval*profiles` figure; UI wording updated.
  - Version bumped to 0.7.1; tests updated; rebuilt `.deb` and installed live; commit/push/tag v0.7.1 and GitHub release.
