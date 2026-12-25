# AGENTS.md — Bahurupa (Linux) handoff

> Single-file project context for coding agents. Read this first. Keep it updated when
> architecture, commands, files or behavior change.
>
> **For live completion status, pending work, known bugs and next steps, read
> [`PROJECT_STATUS.md`](PROJECT_STATUS.md) first.** It is the canonical living tracker
> (what is done/verified, in-progress rotation WIP, pending modern UI redesign, Android
> parity audit, bugs, backlog, commands). Keep it updated every session.

## 1. What this project is

**Bahurupa — Linux edition** is a system-wide DNS firewall, per-app blocker,
transparent outbound proxy and anti-censorship/Fortinet-bypass toolkit for Linux
desktops, inspired by modern Android DNS firewall apps. It was originally a Python daemon
(`src/rethinkd/`) + Python GTK4 app (`src/rethinkapp/`) + vanilla web UI
(`src/rethinkd/ui/`). It is being rewritten as a fast, low-RAM **Rust workspace** in
`crates/` while keeping the same HTTP API and web UI contract.

Goal of the Rust edition:
- DNS filtering (UDP/TCP, blocklists, per-domain rules, sinkhole/NXDOMAIN/SERVFAIL/REFUSED)
- Encrypted upstreams: DoH + DoT with bootstrap IPs; system/plain fallback
- Per-app firewall via dedicated `iptables`/`ip6tables` chains (`owner --uid-owner`)
- Transparent proxy: HTTP CONNECT / SOCKS5, plus TLS-wrapped `https` / `socks5s`
- **Fortinet bypass profile**: probes DoH/DoT endpoints over 443/853 (+ plain fallback),
  selects the first working encrypted resolver, enables encrypted DNS + DNS hijack so
  DNS-based web filtering on FortiGate/college/office Wi-Fi is bypassed where the
  network permits DoH/DoT. This is standards-based circumvention (encrypted DNS +
  user-controlled proxy). It does **not** exploit FortiGate vulnerabilities and cannot
  defeat full TLS deep inspection / default-deny egress. See
  `docs/research-fortinet-bypass.md`.
- Modern native UI in Rust (`eframe`/`egui`) + embedded web UI; CLI `rethinkctl`.
- Headless/background testing via `rethink-app --selftest` and dry-run daemon; never
  opens a foreground window during tests.

## 2. Legend / status

- `[x]` Rust implementation landed
- `[~]` partially implemented / needs verification
- `[ ]` planned / legacy Python still reference
- Legacy Python code under `src/` is kept untouched for reference/comparison until the
  Rust port is fully verified. Do not delete user changes there.

## 3. Architecture graph

```mermaid
flowchart LR
  subgraph UI["Clients"]
    APP["rethink-app (Rust eframe/egui UI)"]
    WEB["Web UI (embedded HTML/CSS/JS)"]
    CTL["rethinkctl (Rust CLI)"]
  end

  subgraph DAEMON["rethinkd (Rust daemon)"]
    API["HTTP API 127.0.0.1:8777 + token auth"]
    CORE["Daemon core / config / activity / geo"]
    BYP["BypassManager (Fortinet bypass probe)"]
  end

  subgraph NET["Data plane (rethink-core)"]
    DNS["DNS server UDP+TCP :5300 / :53"]
    UP["Upstream: system | plain | DoH | DoT (rustls)"]
    FW["Firewall iptables/ip6tables chains"]
    PX["Transparent proxy HTTP/SOCKS5 (+TLS)"]
    BL["Blocklist manager"]
  end

  APP -->|HTTP JSON| API
  CTL -->|HTTP JSON| API
  WEB -->|HTTP JSON| API
  API --> CORE
  CORE --> DNS
  CORE --> FW
  CORE --> PX
  CORE --> BYP
  BYP --> UP
  DNS --> BL
  DNS --> UP
  FW -. "REDIRECT :53" .-> DNS
  FW -. "REDIRECT TCP" .-> PX
  PX -->|HTTP CONNECT / SOCKS5 / TLS| EXIT["User proxy / exit node"]

  classDef rust fill:#0e7490,stroke:#22d3ee,color:#fff;
  class APP,WEB,CTL,API,CORE,BYP,DNS,UP,FW,PX,BL rust;
```

Request flows:
1. App does DNS → iptables `RETHINK_DNS` REDIRECT → `rethinkd` DNS server →
   blocklist matcher → blocked reply or `Upstream` (DoH/DoT/plain/system).
2. App opens TCP → iptables `RETHINK_PROXY` REDIRECT → local proxy listener →
   reads `SO_ORIGINAL_DST`, peeks TLS SNI for bypass rules → direct or via configured
   HTTP/SOCKS5/TLS proxy.
3. UI/CLI → loopback HTTP API (`X-Auth-Token` or `rethink_token` cookie) → daemon
   updates config + applies DNS/firewall/proxy live.
4. Fortinet bypass: UI/API triggers probe across DoH/DoT/plain candidates → first
   working encrypted resolver is saved to `dns.upstream` and bypass config; DNS
   hijack/firewall order is applied.

## 4. Repository layout

```
Cargo.toml                     Rust workspace (version 0.3.0)
VERSION                        version file
crates/rethink-core/           library: config, activity, dns (wire/upstream/server),
                               blocklists, http_client (rustls), firewall, proxy,
                               geo, bypass, client, util
crates/rethinkd/               daemon binary + HTTP API server
crates/rethinkctl/             CLI binary
crates/rethink-app/            native Rust GUI (eframe/egui) + --selftest
src/rethinkd/, src/rethinkapp/ legacy Python implementation (reference, untouched)
src/rethinkd/ui/               embedded web UI assets (still served by Rust daemon)
bin/rethinkctl                 legacy Python CLI (reference)
tests/                         legacy Python unittest suite (reference/regression)
packaging/, systemd/           installers/unit files (update to Rust binaries)
docs/api.md                    HTTP API contract (v0.2)
docs/research-fortinet-bypass.md  research findings + citations + limitations
AGENTS.md                      this handoff file
```

## 5. Key design details

### Rust workspace crates
- `rethink-core` (no async runtime; std threads + blocking sockets for low RAM):
  - `config.rs`: typed `ConfigData` with `protected`, `dns`, `blocklists`, `domains`,
    `firewall`, `proxy` (has `local_port`, 0 = reuse `port` for compat), `bypass`
    (new), `settings`. Atomic JSON save (0640), token file (0640), import validation.
    Default block modes: `sinkhole|nxdomain|servfail|refused`; filtering modes:
    `both|dns|firewall`.
  - `activity.rs`: ring query log (default 500), 600 events, 60 one-minute buckets,
    24 hourly buckets, top blocked, by type, counters.
  - `dns/wire.rs`: parse questions, synthesize blocked replies, extract answer IPs.
  - `dns/upstream.rs`: system (exclude loopback nameservers), plain, DoH (POST
    application/dns-message, rustls+webpki-roots, bootstrap IPs for known providers),
    DoT (2-byte framing over TLS). `doh_probe`/`dot_probe`/`plain_probe`.
  - `dns/server.rs`: UDP+TCP listeners, worker queue (24 workers), hooks
    matcher/on_query/on_answers, mutable block mode.
  - `blocklists.rs`: built-in categories, builtin tracker seed, hosts/domains/dnsmasq/
    adblock parser, custom URL lists, cache, walk-up domain matching.
  - `http_client.rs`: minimal HTTP/1.1 over TCP/rustls, redirects, chunked decode,
    bootstrap map (`cloudflare-dns.com`, `dns.google`, `dns.quad9.net`,
    `dns.adguard-dns.com`).
  - `firewall.rs`: pure rule generators + iptables/ip6tables executor, dry-run,
    counters, `/proc` app discovery. Chains `RETHINK_APPS` (filter), `RETHINK_DNS`
    and `RETHINK_PROXY` (nat), jumps from `OUTPUT` with comment `rethink-root`.
  - `proxy.rs`: transparent listener, `SO_ORIGINAL_DST`, SNI peek, bypass LAN/domains,
    HTTP CONNECT/SOCKS5 handshakes, TLS-wrapped proxy variants (`https`, `socks5s`),
    two-way relay.
  - `geo.rs`: iptoasn dump download/cache/parse (v4+v6 range tables), pending IPs,
    country/ASN stats.
  - `bypass.rs`: candidate DoH/DoT endpoints per provider, probe report, technique
    list, selection. Daemon applies selected resolver and persists bypass state.
  - `client.rs`: shared API client for CLI/GUI (HTTP to loopback, token discovery).
- `rethinkd` binary: `--config PATH`, `--dry-run`, `--verbose`, `--version`.
  Prints `rethinkd <ver> → http://127.0.0.1:8777/` to stderr. Signals SIGINT/SIGTERM.
- `rethinkctl`: mirrors legacy subcommands + `bypass status|on|off|probe`.
- `rethink-app`: eframe/egui sidebar UI (crates/rethink-app: `state.rs` background
  poller + `app.rs` pages): Home, Firewall, DNS & Blocklists, Fortinet Bypass, Proxy,
  Logs & Activity, Statistics, Configure, About. `--selftest [secs]` runs headless
  against the daemon and prints
  `rethink-selftest: connected=true version=0.3.0 protected=true pages=about,bypass,configure,dns,firewall,home,logs,proxy,stats ... trunc=0 keys=true/false errors=0`
  and exits by itself (exit 0 connected, 1 offline). `--ui` prints/opens the web UI
  URL and exits (only launches xdg-open when DISPLAY/WAYLAND_DISPLAY is set). No
  foreground window in selftest.

### HTTP API (v0.2, see docs/api.md)
Auth: `GET /api/session` is anonymous; all other `/api/*` need `X-Auth-Token` or
`rethink_token` cookie. Static `/`, `/index.html`, `/app.js`, `/style.css`, `/icon.svg`.
Routes:
- `GET /api/status`, `/api/stats`, `/api/stats/countries`, `POST /api/geo/refresh`
- `POST /api/protected {on}`
- `GET/POST /api/apps`, `DELETE /api/apps/<uid>`, `POST /api/apps/refresh`,
  `POST /api/policy {policy}`
- `GET/POST /api/blocklists`, `POST /api/blocklists/custom`,
  `DELETE /api/blocklists/custom/<id>`, `POST /api/blocklists/refresh`,
  `POST /api/blocklists/test {domain}`
- `GET /api/dns`, `POST /api/dns/upstream {type,url}`, `POST /api/dns/domain`,
  `DELETE /api/dns/domain/<domain>`, `POST /api/dns/hijack`,
  `POST /api/dns/blockmode {mode}`, `POST /api/dns/clearlog`
- `GET/POST /api/proxy`, `POST /api/proxy/toggle {enabled}`
- `POST /api/mode {mode}`; `GET/POST /api/config`; `GET/POST /api/settings`
- `GET /api/activity?limit=N`
- **New:** `GET /api/bypass`, `POST /api/bypass` (update bypass settings),
  `POST /api/bypass/probe` (run probes, optional `apply`), `POST /api/bypass/activate`,
  `POST /api/bypass/disable`. Bypass response includes `probes` and `selected`.

### Config defaults
```json
{
  "protected": true,
  "dns": {"enabled": true, "listen": ["127.0.0.1:5300","127.0.0.42:53"],
          "hijack": true, "upstream": {"type":"system","url":""},
          "block_mode":"sinkhole", "log_size":500},
  "blocklists": {"categories": "<seeded>", "custom": []},
  "domains": {"block": [], "allow": []},
  "firewall": {"enabled": true, "policy":"allow", "apps": {}},
  "proxy": {"enabled": false, "type":"http", "host":"", "port":0,
            "local_port":0, "username":"", "password":"",
            "bypass_lan": true, "bypass_domains": []},
  "bypass": {"enabled": false, "auto_select": true, "prefer":"doh",
             "provider":"auto", "custom_doh":"", "custom_dot":"",
             "probe_on_start": false, "last_selected":"", "last_probe_at":0},
  "settings": {"theme":"dark","start_protected":true,
               "log_level":"info","listen":"127.0.0.1:8777"}
}
```
Proxy `type` accepts `http|socks5|https|socks5s`. API `/api/proxy` still uses
`password_set` and omits password; `password` is write-only.

## 6. Fortinet bypass research summary (see docs for citations)

Findings:
- FortiGate/FortiOS can apply DNS filter, web filter, application control, SSL/SSH
  inspection. Recent FortiOS (7.0+) can inspect DoT/DoH, block known DoH servers via
  external blocklists, and (8.0+) strip/block ECH.
- DoH over HTTPS/443 to an unblocked or custom resolver evades port-53 DNS filtering
  and is hard to distinguish from normal HTTPS unless app control/SNI/deep inspection
  blocks the endpoint.
- DoT/853 is easier to block (port-based); use only as fallback.
- Bootstrap IPs prevent local DNS poisoning from preventing DoH/DoT setup.
- Direct HTTP/SOCKS5 proxies may be blocked by app control; TLS-wrapped proxy on 443
  (`https`/`socks5s`) blends with HTTPS and is supported.
- ECH hides SNI, but FortiOS 8.x can block/strip it; rustls client support here does
  not advertise ECH. DPI-resistant tunnels (Xray/VLESS+REALITY, Shadowsocks, obfs4,
  Snowflake/meek) are documented as external options rather than reimplemented.
- No implementation of Fortinet vulnerability exploitation (e.g. CVE-2022-40684 or
  DNS type-65 filter bypass FG-IR-24-053); those are patched/vendor issues.
- Cannot guarantee bypass against full TLS deep inspection with trusted CA,
  default-deny egress, or ECH blocking. UI/docs must say so honestly.

## 7. Commands

```bash
# Rust workspace
cargo build --workspace
cargo test --workspace                        # 35 tests: core 16, upstream 5, daemon API 6, daemon unit 1, CLI 4, app selftest 3
cargo build --release -p rethinkd -p rethinkctl -p rethink-app
./target/release/rethinkd --dry-run --config /tmp/rethink-dev/config.json
./target/release/rethinkctl status
./target/release/rethink-app --selftest 5      # headless, no window
make test                                      # cargo test --workspace
make smoke                                     # Rust dry-run daemon + API + CLI + selftest
make build                                     # release binaries
make deb                                       # Rust .deb + source tarball + SHA256SUMS
# Legacy Python (reference only; not required by the Rust app)
cd tests && python3 -m unittest discover -p "test_*.py" -v
PYTHONPATH=src python3 -m rethinkd --dry-run --config /tmp/dev.json
```

Unprivileged dev: use `--dry-run`; config path via `RETHINK_CONFIG`; token at
`<config dir>/token`; API listen set in `settings.listen` (use free port in tests).
Dry-run firewall records no real iptables rules; DNS/proxy still bind on high ports.

## 8. Migration checklist (Rust)

- [x] Workspace + core config/activity/util
- [x] DNS wire/upstream/server, blocklists
- [x] HTTP client over rustls, firewall rules/executor, proxy, GeoIP, bypass core
- [x] `rethinkd` daemon + HTTP API server (all v0.2 routes + bypass; embedded web UI)
- [x] `rethinkctl` Rust CLI parity + bypass commands (bypass on=activate, off=disable)
- [x] `rethink-app` Rust eframe/egui UI + headless `--selftest`
- [x] Rust tests (crates/rethink-core/tests/core.rs, crates/rethinkd/tests/api.rs,
      crates/rethinkctl/tests/cli.rs, crates/rethink-app/tests/selftest.rs) — 17 pass
- [x] Makefile/packaging/systemd/README/VERSION (0.2.0) updated to Rust binaries;
      Python src/ kept untouched as reference
- [x] Smoke test (`packaging/smoke.sh`), live probe/DoH resolution verification,
      idle RAM check (~4.1 MB RSS for release rethinkd)
- [x] `docs/research-fortinet-bypass.md` finalized with sources/limitations
- [x] Update this AGENTS.md when done

## 9. Gotchas / invariants

- Never let DNS upstream be loopback when system resolver is systemd-resolved and
  hijack is on (loop prevention); `system_nameservers()` filters loopback.
- Firewall must use IPv4 CIDRs only with iptables and IPv6 CIDRs only with ip6tables;
  `family_of()` handles this. Own UID is exempt in all chains.
- Chain jumps are idempotent and only live in our own chains; protected=false removes
  jumps, leaving other firewall rules untouched.
- Dry-run must never spawn iptables (but `available()` still reflects real caps).
- Token export must never include token; config import validates unknown keys/types
  and keeps `settings.listen` unchanged.
- API handlers map validation errors to 400, missing -> 404, else 500 JSON `{error}`.
- Static web UI assets must be embedded or readable without external CDNs.
- No background foreground window in tests; `--selftest` must exit by itself.
- Cargo network here can be flaky (crates.io resets); retry or use already-fetched
  cache. Workspace deps are intentionally small.

## 10. Recent work log

- Researched Fortinet bypass techniques (Firecrawl: FortiOS DoT/DoH inspection, DoH
  blocklists, ECH control, SNI spoofing paper, circumvention comparisons); sources
  and honest limitations written up in `docs/research-fortinet-bypass.md`.
- Created Rust workspace and core modules listed above.
- Implemented `rethinkd` (`daemon.rs` wiring, `api.rs` HTTP server + auth + embedded
  UI assets), matching legacy API tests plus bypass endpoints and wildcard proxy
  listener support.
- Implemented `rethinkctl` parity + `bypass status|on|off|probe|activate|set`; token
  rotation writes 0640 token and daemon reads token per request.
- Implemented `rethink-app` native eframe/egui UI (9 pages, themes, combos, metric
  cards, charts) and headless `--selftest`; verified no window is created.
- Verified manual integration script: 70+ checks across auth, status, protected,
  apps, blocklists, per-domain rules, DNS wire replies for all 4 block modes, live
  DNS resolution, stats/activity, mode switching, proxy, config import/export,
  settings, bypass API, CLI and selftest — all passed.
- Live network bypass verification: `rethinkctl bypass probe` found Cloudflare DoH
  (~25 ms); `rethinkctl bypass activate` persisted it and a UDP query to the local
  resolver returned real A records for example.com via DoH.
- Added Rust test suite (17 tests, all passing) and fixed IPv6 hosts-list parsing in
  `blocklists.rs::looks_ip` found by tests.
- Cleaned all compiler warnings (ring provider deprecation explicitly allowed with
  rationale), set `doctest = false` for core to avoid broken environment rustdoc.
- Updated Makefile, packaging/smoke.sh (no Python required for smoke port picking now
  uses `ss`), systemd unit (ExecStart=/usr/bin/rethinkd), packaging launchers,
  build-deb.sh (builds/stages Rust binaries, Depends libc6/libgcc-s1/iptables),
  README, VERSION=0.2.0, docs/api.md.
- Release build: rethinkd 2.7 MB, rethinkctl 1.9 MB, rethink-app 7.1 MB; release
  rethinkd idle RSS 4.1 MB (28 threads: API + DNS workers + poll loops). `make smoke`
  and `make deb` both pass; `.deb` 3.4 MB, no Python files in package.
- Not verifiable here: real iptables with root (dry-run + rule-gen tests only), live
  FortiGate network conditions, and opening the windowed GUI (no display/Xvfb); UI
  code compiles and headless selftest passes.

## 11. Linux production hardening log (2026-12-22)

- Added privilege-aware runtime: `rethinkd --install-system --enable` installs a
  root systemd service (`/etc/rethinkd`, `rethinkd.service`) for admin use;
  per-user fallback via `--install-user-autostart --enable --config PATH`; status
  exposes `privileged`, `limited`, `admin_available`, `dry_run`, `platform`,
  `features`, plus `dns.listen` (configured) and `dns.redirect` (hijack target).
  `rethinkctl setup [--standard] [--dry-run]` and `rethinkctl autostart on|off|status`
  drive these flows. Unprivileged mode is honestly labelled "standard (limited)".
- Resource tuning for low RAM/CPU/battery: DNS workers 2-4 with condvar waits and
  250 ms UDP timeout; blocking `accept()` in API/DNS-TCP/proxy listeners with
  loopback wake-on-shutdown; daemon maintenance loop 1000 ms; GUI polls 3 s
  connected / 4 s offline; lazy GeoIP: `/api/stats/countries` only fetched while
  Statistics is open and range tables load on demand (idle daemon ~4 MB RSS).
- `system` DNS upstream falls back to `/run/systemd/resolve/resolv.conf` real
  uplinks when `/etc/resolv.conf` is only the 127.0.0.53 stub; loopback nameservers
  still filtered for loop prevention.
- Native UI responsive tiling: sidebar only when width >= 900 && height >= 640,
  otherwise compact top tab bar; inline header at content width >= 820; banners and
  toasts render in normal flow (no overlay); `two_pane` >= 840; metric/card grids
  reflow 4/2/1; custom-painted pills/dots; branched DNS/proxy/logs/filter rows;
  sidebar scroll with pinned status card; work at 360x320 through 1180px+.
- Real vector icons hand-drawn via egui painter (`icons.rs`) and clean teal shield
  SVG app icon; demo placeholder domains removed from UI hints and runtime data.
- Packaging metadata: `packaging/icons/io.github.kusal630.Bahurupa.svg`,
  `.desktop`, `.metainfo.xml` (AppStream validation passes), Flatpak manifest
  (`packaging/flatpak/...`, standard/limited mode only) and launcher; `build-deb.sh`
  installs desktop/metainfo/icon and refreshes caches.
- Verified: `cargo test --workspace` (17 pass), `make smoke`, `make deb`
  (`dist/rethinkd_0.2.0_amd64.deb` 3.8 MB, `rethinkd_0.2.0_linux_amd64.tar.gz`,
  `SHA256SUMS.txt`), full 24/24 e2e suite against release daemon (auth, four DNS
  block modes over UDP+TCP, live DoH/DoT/plain/system resolution, proxy import +
  local CONNECT tunnel, bypass probe/activate/disable, stats/activity), and tiling
  captures at 360x320, 520x760, 760x600, 900x700, 1180x800.
- Not verifiable in automated shell: interactive polkit password prompt for root
  setup, real iptables rules with root, real FortiGate network, and windowed
  Windows/macOS builds (cross-platform cfg + GitHub Actions workflow added after
  Linux release).

## 12. Cross-platform compile support + release CI (2026-12-22)

- Workspace now compiles on Windows and macOS while keeping Linux behavior
  identical:
  - `rethink-core`: `util::default_config_path` uses `%APPDATA%\rethinkd\config.json`
    on Windows (Linux root/`~/.config` rules unchanged); added portable
    `util::home_dir()`, `util::cache_dir()` (used by `geo.rs`),
    `util::has_kernel_firewall()`. `has_admin_privileges()` is Linux-only (false
    elsewhere). `firewall.rs`: `find_binary` uses `split_paths` + `EXE_SUFFIX`,
    `Firewall::available()` false off Linux, real `apply()` returns
    `NON_LINUX_FIREWALL` (dry-run still emits the rule plan, never execs).
    `proxy.rs`: `SO_ORIGINAL_DST` const is `cfg(target_os = "linux")`; non-Linux
    `original_dst()` returns an honest error (transparent proxy unavailable).
    `client.rs` token lookup includes `%APPDATA%` + default config dir.
  - `rethinkd`: `install_system`/`install_user_autostart` return a clear
    "Linux-only" message off Linux; non-Unix signal handling is a documented no-op;
    status `platform` = `std::env::consts::OS` (`linux`/`macos`/`windows`),
    `running_as` has no fake uid off Unix; `features.*` Linux flags stay false.
  - `rethinkctl`: `setup`/`autostart` explain Linux-only off Linux; `--open`
    uses `xdg-open`/`open`/`cmd /C start`; `find_rethinkd` honors `EXE_SUFFIX`.
  - `rethink-app`: eframe features split — workspace base = `glow, default_fonts`;
    `x11, wayland` only on `cfg(target_os = "linux")`.
  - Tests: permission-mode test (`core.rs`) and SIGTERM test (`api.rs`) are
    `#[cfg(unix)]`; CLI/selftest helpers look for `rethinkd{EXE_SUFFIX}`.
- `.github/workflows/release.yml`: on `v*` tags or `workflow_dispatch` (optional
  `tag` input) builds Linux x86_64 (`make deb`/`build-deb.sh` + tests), Windows
  x86_64 (zip + sha256), macOS `macos-15-intel` + `macos-latest` (tar.gz + sha256),
  then a release job using `gh release upload --clobber` / `gh release create`
  (updates existing releases, never deletes them).
- Not verified locally: Windows/macOS compilation (no rustup/cross targets on
  this machine); only Linux `cargo check --workspace` and `cargo test --workspace`
  were run. Workflow YAML validated with `yq`.

## 13. UI responsiveness/polish + live campus bypass test (2026-12-22)

- Located UI toggle lag: worker emitted WorkerMsg without waking egui, and app
  only scheduled a 1s repaint timer. `state::spawn_worker` now takes an
  `egui::Context` and calls `ctx.request_repaint()` after every snapshot/action
  result/countries message; all commands/refresh wake immediately. Removed the
  unconditional 1s repaint loop (event-driven now; timers only while elevating,
  offline or a toast is expiring), cutting idle UI wakeups to near zero.
- Replaced debug-looking sidebar footer: removed `auto-refresh Ns ago`; clean
  neutral two-line status card with Protected/Unprotected dot + mode label
  (`DNS + firewall` / `DNS only` / `Firewall only`) and a subtle privilege line
  (`Administrator mode` or `Standard mode (limited)`) with hover explanation.
  Added clearer `mode_segmented` buttons + hover hints. Verified tiling captures
  at 360x320, 900x700 and 1180x800 after changes.
- `install.rs` now runs `systemctl enable` then `systemctl restart` so upgrades
  restart an already-active service and load the newly installed binary instead
  of continuing with the old in-memory executable.
- Live SNUC college Wi-Fi bypass test (SSID SNUC, 10.59.x): probe showed Google
  & Quad9 DoH blocked (TLS/timeouts), Google/Quad9/AdGuard DoT timed out,
  Cloudflare DoH (~113 ms), AdGuard DoH (~547 ms), Cloudflare DoT (~17 ms)
  working. Activating bypass selected Cloudflare DoH, installed `RETHINK_DNS`,
  `RETHINK_PROXY`, `RETHINK_APPS` iptables chains, redirected UDP/TCP 53, and
  served system DNS + HTTPS (`example.com`, `reddit.com` HTTP 200). Config
  restored to pre-test state (protected off, bypass off, upstream system).
  This proves encrypted-DNS/port-53 bypass on this network; does not prove
  bypass of full TLS deep inspection or SNI/URL filtering.
- Final checks after fixes: `cargo test --workspace --offline` = 21 passed;
  `make smoke` ok; `make deb` rebuilt new assets; release workflow YAML valid.

## 14. Living status tracker + rotation WIP + bypass re-check (2026-12-22)

- Created `PROJECT_STATUS.md` as the single authoritative status/handoff file (completed,
  in-progress, bugs, backlog, commands, live runtime state). Update it every session.
- Proxy public-IP rotation is **partially implemented (uncommitted WIP)** in
  `crates/rethink-core/src/config.rs` (`ProxyRotationConfig` + `proxy.rotation`),
  `crates/rethink-core/src/proxy.rs` (`parse_public_ip`, `fetch_public_ip_direct`,
  `fetch_public_ip_via_proxy`), `crates/rethink-core/src/http_client.rs`
  (`parse_response` visibility), and `crates/rethinkd/src/daemon.rs` (`proxy_status`
  extension, `check_public_ip`, `configure_rotation`, `rotate_proxy_now`/`_inner`,
  `rotation_tick`, helpers). Still missing: API routes, main-loop scheduler call, Proxy
  UI, `rethinkctl` commands, tests, docs, live verification; 4 dead-code warnings.
- Full modern/materialistic UI redesign requested by user is **not started**.
- Android-app feature parity not formally audited.
- Live bypass re-verified 2026-12-22: root config was unprotected with broken Quad9 DoH
  (HTTP 505 over HTTP/1.1 -> SERVFAIL); re-activated Cloudflare DoH via
  `/api/bypass/activate`; `protected=true`, hijack jump installed, DNS + HTTPS 200 work.
  Current network SSID `001` (`10.153.203.156/24`, public `223.239.58.77`) allows
  Cloudflare/Google/AdGuard DoH and all tested DoT; earlier SNUC campus test blocked
  Google/Quad9 DoH and Google/Quad9/AdGuard DoT but Cloudflare DoH succeeded.
- Known bug: `rethinkctl setup --help` executes setup instead of printing help. Quad9
  DoH HTTP/1.1 incompatibility needs graceful handling. Legacy Python edits under
  `src/`/`tests/` remain uncommitted user work — never include in Rust commits.

## 15. v0.3.0: verified SNUC bypass, live rotation, modern UI, packaging (2026-12-24)

- **Rotation completed and verified live**: API routes + scheduler + CLI + Proxy UI +
  tests landed (previous WIP finished). Root daemon verified with distinct exits on
  network `001` (Tor) and later on SNUC with distinct WARP exits. Fixed
  `ProxyConfig::listen_port()` collision (dedicated default 18080, never upstream port).
  `proxy_status` falls back to last verified `rotation.last_ip` (`cached: true`) after
  daemon restart; UI shows it until refreshed.
- **SNUC Fortinet bypass solved for TCP web traffic**: TLS ClientHello fragmentation,
  decoy SNI, Tor/obfs4 and public proxies failed; Cloudflare WARP via MASQUE over HTTP/2
  (TCP/443, `usque 5.0.0` MIT) worked. Two user services on 18081/18082 with endpoints
  162.159.198.2 / 162.159.199.2 gave distinct exits 104.28.225.172 / .171. Plain user
  `curl` (no proxy flags) reached all tested sites (Netflix 302, Instagram 200, Twitch
  200, Pornhub 302, Wikipedia 301, Reddit 200, YouTube 200, GitHub 200, X 200, Discord
  200, etc.) while root-exempt direct traffic to Netflix/Instagram/Twitch/Pornhub timed
  out. Manual and timed (20 s test) rotation changed the public IP and left Netflix 302;
  production schedule restored to 5 min.
- **Firewall loop fix**: `RETHINK_PROXY` caught local helper traffic to public WARP
  endpoints and looped it into our own proxy. Added `proxy.exempt_cidrs` (config field,
  CIDR validation/normalization in `POST /api/proxy`, status exposure, Proxy UI field,
  pure rules + API tests) with default WARP ranges `162.159.192.0/20`,
  `188.114.96.0/22`, `2606:4700:103::/48` emitted as RETURN before REDIRECT per family.
- **Packaging**: `packaging/rethink-warp-helper` (bash) installs pinned `usque` with
  SHA-256 check, registers two devices if needed, writes/restarts two `systemd --user`
  services, prints rethinkctl steps; installed by `.deb`. User lingering enabled.
  Version bumped to **0.3.0** (VERSION, Cargo workspace/lock, metainfo release notes,
  tests/docs). `make smoke`, `make deb`, `bash -n`, desktop-file-validate,
  appstreamcli validate and workflow YAML validated.
- **UI**: modern teal/dark redesign confirmed via Xephyr captures at 1180x800,
  900x700, 360x320 (Proxy page shows rotation controls; new Redirect-exempt CIDRs
  field). Live `--selftest` passed connected/version 0.3.0/errors=0/trunc=0.
- **Remaining**: commit/push non-legacy files, publish v0.3.0 GitHub release preserving
  all older releases, align dpkg-installed package (old 0.1.3 package still listed) by
  installing rebuilt 0.3.0 `.deb`; Windows/macOS CI not locally built; real-display GUI
  interaction beyond Xephyr; optional future Rust-native tunnel manager.

## 16. v0.3.1 rotation reliability + Fortinet-ready exit pool (2026-12-24)

- Public-IP rotation on Fortinet/filtered Wi-Fi fixed:
  - `crates/rethink-core/src/proxy.rs`: handshake IO timeouts map to readable
    `timed out (proxy or exit unreachable/blocked)` and `is_transport_proxy_error`
    distinguishes transport failures from HTTP/auth replies.
  - `crates/rethinkd/src/daemon.rs`: once an endpoint fails at transport level in a
    rotation, all sibling profiles sharing `(kind, host, port)` are skipped with
    `{skipped:true,endpoint_failed:true}`; active endpoint failure also seeds this set.
  - Tests: 40 pass (`cargo test --workspace --offline`), incl. shared dead endpoint
    skip + working WARP selection and timeout error clarity.
- `packaging/rethink-warp-helper` upgraded:
  - `--backend both` builds 9 WARP + 20 Tor profiles; `auto` keeps both when
    `--accept-tos` and Tor works; uses verified usque default DNS flags.
  - Installs `rethink-warp-network.timer` (5 s): route/interface fingerprint change
    restarts all WARP units (fix stale sockets after Wi-Fi switch); round-robin
    health probe restarts individual hung/stalled WARP slots; post-install probe
    retries restart failed slots.
- Live laptop: 0.3.1 `.deb` installed (`/usr/bin/*` updated), DNS upstream restored
  to Cloudflare DoH (Quad9 blocked on SNUC; user allowed DNS change), combined pool
  imported (9 WARP active 18081..18089 + 20 Tor on 9050, active WARP-07), rotation
  verified changing public IP with Netflix 302, `rethink-app --selftest 5` passes
  0.3.1/errors=0. All 9 WARP ports verified answering; watchdog restart tests pass.
- Not done yet: final live SNUC switch verification (avoid switching Wi-Fi from an
  agent session because tool/model connectivity can drop), commit/push non-legacy
  files, GitHub `v0.3.1` release assets. Legacy Python edits remain uncommitted.

## 17. v0.3.2 blocklists, WireGuard import, expanded WARP pool, cooldown release (2026-12-24)

- Blocklists: each category has a description; app/sidebar shows domain counts and
  auto-fetches missing lists at startup and empty lists when enabled. Added 8 selectable
  preset URL lists (`PRESETS`: HaGeZi PRO mini, HaGeZi TIF mini, Phishing Army, HaGeZi
  NSFW/Social/Gambling mini, OISD Big, StevenBlack Fake News) with Add/Remove/toggle and
  per-list domain counts; custom parser auto-detects hosts, plain domain, dnsmasq,
  wildcard and Adblock (`||domain^`) formats; duplicate URL reuse; background refresh
  endpoint `POST /api/blocklists/refresh?background=1`; startup refreshes missing cached
  categories/custom lists. API response includes category descriptions, preset catalog
  state and custom list names; tests added.
- WireGuard/Proton `.conf` import: Rust parser + sanitized `0600` per-profile config
  under daemon private `wireguard/`; helper pinned `wireproxy` v1.1.3. `.deb` now bundles
  `/usr/lib/rethinkd/wireproxy`; helper script extracts with `--no-same-owner` and falls
  back to `/var/lib/rethinkd/wireproxy` under the service's read-only `/usr`. Core
  `ensure_helper_installed()` auto-runs packaged `rethink-wg-helper install`; daemon API
  `POST /api/proxy/wireguard/helper`; app shows no terminal instructions, offers
  "Install helper now". Imported test Proton-style config worked; private key never in
  API/config/exports; activation timeout extended (8 s traffic, 6 s startup) and honest
  when UDP is blocked. Tested helper install endpoint live: ready at `/usr/lib/rethinkd/wireproxy`
  (v1.1.3). Live UI test droplet was removed after verifying.
- Expanded WARP pool: `rethink-warp-helper install --accept-tos --warp-count 19`
  generated 19 WARP slots on 18081..18099; 19 WARP + 20 Tor profiles imported (39).
  SNUC currently exposes 4 distinct public IPs among 19 slots
  (`104.28.193.171/.172`, `104.28.225.171/.172`); Tor slots unreachable on SNUC.
  Duplicate IP slots are honestly reported as duplicates, not distinct exits.
- Rotation fallback: during cooldown rotation still probes profiles to notice changed IPs,
  prefers fresh distinct IP, never selects same/current IP, and once all reachable distinct
  IPs are in cooldown selects least-recently-used reachable distinct IP (`reused: true`,
  attempt `selected: true`); fails with same-IP error only when no distinct IP exists.
  Added **cooldown release** feature: `POST /api/proxy/rotation/release` accepts
  `{ip}` / `{profile_key}` / `{profile}` / `{index}` / `{all:true}` and optional
  `{use:true}` (switch to matching profile + verify public IP). Proxy UI history rows
  have **Use again** (release + switch now) and **Clear cooldown** buttons plus **Clear
  all cooldowns**; CLI `rethinkctl proxy-release <ip|profile> [--use] | --all`; tests for
  API + CLI + UI compile added. Live rotation on SNUC after 39-profile import changed
  active WARP-07 → WARP-10 and public IP `104.28.225.171` → `104.28.225.172`.
- Version bumped to **0.3.2** across VERSION/Cargo/metainfo/README/tests/docs.
  `cargo test --workspace --offline` 44 tests pass; `make smoke` ok; `make deb` built
  `rethinkd_0.3.2_amd64.deb` (bundled wireproxy), source tarball + SHA256SUMS.
  An earlier 0.3.2 build was installed live (daemon/proxy protected, Cloudflare DoH,
  39 profiles, wireproxy ready); the final rebuild adding cooldown release was built and
  published, but installing it on this laptop still needs admin approval because no
  polkit authentication agent is running (`pkexec`/`sudo` wait for auth).
- Legacy Python edits under `src/`, `tests/`, `bin/` remain uncommitted user work.
  Committed non-legacy files on `main` (`703e25c`), pushed and tagged `v0.3.2`;
  GitHub release v0.3.2 published with deb/tar/SHA256, older releases preserved.


## 18. v0.4.0 one-time root setup, modern fonts, remaining parity (2026-12-24)

- **Root lifecycle / autostart**:
  - `crates/rethink-app/src/app.rs`: first-launch decision persisted per user in
    `$XDG_CONFIG_HOME/rethinkd/ui-state.json` (`root_prompt: granted|declined`,
    `root_prompt_at`). After a recorded decision the app never auto-prompts at login
    again; a declined decision starts standard mode directly. Explicit Configure
    actions can still request admin permission.
  - Configure page **Root service & start at login**: shows root service
    installed/enabled/active + per-user autostart status, buttons to enable/repair the
    root service (pkexec once), toggle root boot autostart and toggle standard-mode
    user login autostart. Sidebar privilege label removed (only Protected/Unprotected
    + module mode remains).
  - `crates/rethinkd/src/install.rs`: public `system_service_installed/active/enabled`,
    `user_autostart_installed`, `disable_user_autostart`,
    `set_system_service_autostart`, `service_status_value`.
  - `crates/rethinkd/src/main.rs`: `rethinkd --service-autostart on|off|status [--dry-run]`.
  - API: `GET /api/service`, `POST /api/service/autostart` (root/user target);
    status includes `service`. CLI: `rethinkctl root-autostart on|off|status`, status
    prints root/user autostart state. Turning root boot autostart off does not stop
    the running daemon. `.deb` postinst still enables root service automatically.
- **Modern UI**: bundled `assets/fonts/Inter-{Regular,Medium,SemiBold}.otf` +
  `JetBrainsMono-Regular.ttf` (+ license files) under `crates/rethink-app/assets/fonts`,
  embedded via `theme::install_fonts` and called from `app.rs`; refined dark palette,
  radius/margins/typography; verified via Xephyr at 1180x800.
- **Android parity backend + surfacing**:
  - Wildcard/regex per-domain rules: `normalise_domain_rule` accepts plain,
    `*.domain`, `re:<regex>`; `regex-lite` dependency; blocklists match wildcard
    subdomains and case-insensitive regex; allow wins; DNS page hint/input updated.
  - Local DNS rewrites: `DomainsConfig.rewrites`, `normalise_rewrite_domain/target`,
    `rewrite_target()` exact + wildcard suffix lookup, `dns::wire::rewrite_reply`
    (A/AAAA or clean NODATA), `DnsHooks.rewrite` checked before block rules; API
    `POST /api/dns/rewrite`, `DELETE /api/dns/rewrite/<domain>`; DNS page section;
    CLI `rewrite`, `unrewrite`.
  - QUIC + IP denylist: `FirewallConfig.block_quic`, `FirewallConfig.ip_denylist`;
    `firewall::app_rules_full` emits per-family UDP/443 drop and destination CIDR drops
    before app policy; API `POST /api/firewall` validates booleans/up to 512 CIDRs;
    Firewall page Advanced network filters section with multiline denylist; CLI `quic
    on|off|status`, `ipblock list|add|remove`.
  - Per-app monitor: `AppUsageMonitor` samples `/proc` sockets/processes every 5 s
    plus `RETHINK_APPS` counters into 120-sample ring; `GET /api/apps/usage`; Firewall
    page panel with connection sparkline and per-app rows; CLI `app usage`.
  - Tests added in core/api/cli; `cargo test --workspace --offline` 45 pass, 0 warnings.
- **Version/docs/release**: bumped to **0.4.0** in VERSION/Cargo workspace+lock/tests,
  README, docs/api.md, docs/android-parity.md, metainfo (new 0.4.0 release entry
  preserving 0.3.2+), PROJECT_STATUS.md, AGENTS.md. Release packaging
  (`make deb`, smoke, metadata validation) and GitHub v0.4.0 release published while
  preserving older releases. Legacy Python edits under `src/`, `tests/`, `bin/` remain
  untouched/uncommitted.

## 19. v0.5.0 networking lifecycle safety + Bahurupa rebrand (2026-12-25)

- **Never blackhole the laptop**:
  - `rethink-core/src/firewall.rs`: listener-readiness flags (`set_listener_ready`,
    `set_dns_listener_ready`, `set_proxy_listener_ready`); redirects for DNS/proxy are
    omitted unless the listener is ready; transactional `apply()` rolls back through
    `clear_unlocked()` on failure; `clear()` removes jumps, flushes/deletes own chains
    and ignores missing chains.
  - `rethinkd/src/daemon.rs`: starts/binds DNS and transparent proxy strictly before
    firewall, sets readiness, rolls back firewall on failure, `shutdown()` is
    idempotent and clears firewall first, runtime apply errors propagate/log clearly.
  - `rethinkd/src/main.rs`: per-config instance lock (`lock.rs`, Unix `flock` with PID
    diagnostic; non-Unix fallback) acquired before clearing stale rules; API bound
    before firewall apply; actionable errors for DNS (`dns.listen`), proxy
    (`proxy.local_port`) and API (`settings.listen`) conflicts; new
    `rethinkd --cleanup [--dry-run]` (leaves rules untouched when lock is held).
  - `rethinkd/src/install.rs` + `systemd/rethinkd.service`: `ExecStopPost` cleanup,
    `TimeoutStopSec=15`, service start/restart verification and diagnosis.
  - `packaging/build-deb.sh`: `cleanup_firewall()` in postinst/prerm/postrm (runs
    `rethinkd --cleanup` plus direct iptables/ip6tables fallback) on install, upgrade,
    removal and purge, before service restart.
  - GUI `rethink-app/src/app.rs`: `elevate_and_start` returns `(bool, decision, msg)`,
    verifies root service stays active, falls back to standard mode, captures standard
    daemon stderr to `~/.config/rethinkd/daemon.log`, detects immediate exit and shows
    real error tail in the offline banner; autostart helper output captured.
  - Tests: firewall readiness/rollback/clear unit tests in `core.rs`; API tests
    `daemon_single_instance_lock_and_cleanup_semantics` and
    `daemon_startup_fails_cleanly_on_port_conflicts` (DNS/proxy/API conflicts and
    listener release). `cargo test --workspace --offline` = **47 passed**, 0 warnings.
- **Bahurupa rebrand**: visible name **Bahurupa**, app ID `io.github.kusal630.Bahurupa`,
  repo `kusal630/bahurupa-linux`; internal binary/crate/service/package/chain/config
  names remain `rethinkd`, `rethinkctl`, `rethink-app`, `RETHINK_*`, `/etc/rethinkd`
  for compatibility. Renamed packaging desktop/metainfo/flatpak/icon files; new glossy
  prism+spectrum SVG in `packaging/icons/io.github.kusal630.Bahurupa.svg` and
  `crates/rethinkd/assets/logo.svg`; native procedural prism `window_icon()` and
  `draw_brand_logo()` in `crates/rethink-app/src/icons.rs` used by sidebar/compact/About;
  embedded legacy web UI strings (`Rethink Root`, `rethink-root-linux`) replaced at
  serve time in `api.rs` so legacy `src/` files stay untouched. About/README/docs say
  "inspired by modern Android DNS firewall apps" instead of naming the old app.
  Version **0.5.0** in VERSION/Cargo workspace+lock/tests/docs/metainfo (metainfo keeps
  0.4.0 and earlier entries); release artifacts renamed `bahurupa_*` (Debian control
  `Package:` stays `rethinkd` for seamless upgrade). README gained a startup/cleanup
  safety section. `make smoke`, `make deb`, desktop-file-validate, appstreamcli validate
  pass. Legacy Python edits under `src/`/`tests/`/`bin/` remain uncommitted.
- **Laptop install verified**: `rethinkd 0.5.0` installed from `dist/bahurupa_0.5.0_amd64.deb`;
  root `rethinkd.service` active + enabled, protection ON, firewall active and port-53
  hijack bound on `127.0.0.42:53`/`127.0.0.1:5300`, API `127.0.0.1:8777`.
  `rethink-app --selftest 5` connected=true version=0.5.0 protected=true errors=0;
  DNS resolution through `127.0.0.42` works and HTTPS (example.com, Cloudflare DoH)
  works. New `io.github.kusal630.Bahurupa` desktop/metainfo/icon installed, no old
  `RethinkRoot` files remain. Old `rethink-warp-01..19.service` user units keep their
  old description and auto-restart/failed state (untouched).
- **Repo/release**: GitHub repo renamed `kusal630/bahurupa-linux`, local folder renamed
  `bahurupa-linux`, commit `370948d` pushed, tag `v0.5.0` and GitHub release published
  with `bahurupa_0.5.0_amd64.deb`, `bahurupa_0.5.0_linux_amd64.tar.gz`, `SHA256SUMS.txt`
  preserving v0.4.0 and older releases.


## 20. v0.6.0 logo/refresh redesign + live public-IP rotation (2026-12-25)

- Superseded the prism logo with a handcrafted glossy blue/cyan **shield-and-fence**
  SVG at `packaging/icons/io.github.kusal630.Bahurupa.svg` (also copied to
  `crates/rethinkd/assets/logo.svg`); rendered/embedded 256×256 RGBA at
  `crates/rethink-app/assets/logo-256.{png,rgba}` is used by
  `icons::brand_image`/`draw_brand_logo` and `window_icon()`. Image generation tool
  was unavailable (provider balance), so the mark was authored as SVG and rendered
  with cairosvg + ImageMagick; inspected in Xephyr captures.
- `crates/rethink-app/src/icons.rs`: `Icon::Refresh` is now two clean clockwise
  circular arrows; `Icon::Rotate` is three chasing arrows (distinct rotation symbol).
  `app.rs` loads the embedded logo texture at startup and passes it to brand drawing.
- Public-IP rotation restored/verified live: repaired `~/.local/share/rethink-warp`,
  installed 12 WARP MASQUE exits via `packaging/rethink-warp-helper install
  --accept-tos --backend warp --warp-count 12` (`rethink-warp-01..12` user services
  on 18081..18092 + network-change timer), imported 12 profiles into `rethinkd`,
  enabled proxy + auto rotation every 30 min. `rethinkctl proxy-rotate` verified
  WARP-01 → WARP-02 changing public IP 104.28.225.171 → 104.28.225.172 while HTTPS
  stayed HTTP 200. Current SNUC network exposes 4 distinct IPs among 12 WARP slots;
  helpers/UI report duplicates honestly.
- Version **0.6.0** across VERSION/Cargo/tests/docs/metainfo; CLI test fixture now
  reserves a free `proxy.local_port` to avoid collision with a live daemon on 18080.
  `cargo test --workspace --offline` 47 pass, 0 warnings; `make smoke`, `make deb`,
  desktop-file/AppStream validation pass. Laptop package `bahurupa_0.6.0_amd64.deb`
  installed via graphical sudo prompt; root service active/enabled, protection ON,
  selftest connected=true version=0.6.0 protected=true errors=0.
- GitHub repo renamed `kusal630/bahurupa-linux`; origin URL updated. Commit/tag
  `v0.6.0` pushed and release `v0.6.0` published with bahurupa_0.6.0 assets and
  SHA256SUMS, preserving all older releases. Legacy Python edits under `src/`,
  `tests/`, `bin/` remain untouched/uncommitted. Local folder path still
  `spectra-linux` (historical name; GitHub remote is `bahurupa-linux`).


## 21. v0.6.1 Logs/DNS consistency, strict rotation, per-profile IPs, maps/icons, 50 WARP slots (2026-12-25)

- Logs/Activity: `activity.rs` `blocked_log`/`blocked_events`/`system_event`, proxy SNI/Host and firewall blocked events; `/api/activity` returns `{events, blocked_events}`, `/api/dns` exposes `blocked_log`; Logs page uses `/api/stats` + retained rings + inline mode selector/banner and separate scroll areas.
- DoH/QUIC bypass: proxy checks TLS SNI and HTTP `Host` against blocklists; firewall drops UDP/443 when proxy enabled; verified live with `curl --doh-url https://cloudflare-dns.com/dns-query https://pornhub.com`.
- Strict rotation: `rotate_proxy_inner` rejects current IP, cooldown IPs/profiles; removes fallback/reuse; honest `no fresh public IP available`; release controls remain.
- Per-profile IPs: daemon `profile_ips` cache, background parallel probe `POST /api/proxy/profiles/refresh|probe`, `GET /api/proxy` exposes per-profile `public_ip`/`ip_probe` and `exit_ips` duplicate summary; Proxy UI auto-probe, per-row IP and duplicate badges; CLI `rethinkctl proxy-check-ips`; API/CLI tests added.
- UI: `worldmap.rs` rasterizes cached Modern heat + Classic 1000x395 world maps rendered in Stats below/above preserved GeoIP pills, counts, country and ASN lists; `icons.rs` redesigned all nav icons with soft duotone fills. Headless `--selftest` still passes.
- Live WARP pool: 50 slots `rethink-warp-01..50` on ports 18081..18130 via helper; 50 profiles imported into root config, auto-rotation 30 min; SNUC exposes 5 distinct public IPs (duplicates reported honestly; strict rotation exhausts after fresh IPs used). Tor blocked on SNUC. Root `rethinkd 0.6.1` service active/enabled, protection ON, strict rotation success + honest no-fresh failure verified; `make smoke`/`make deb` passed, `.deb` installed live, selftest 0.6.1 errors=0.
- Legacy Python edits under `src/`/`tests/`/`bin/` remain untouched/uncommitted; release `v0.6.1` assets published preserving older releases.


### v0.6.1 addendum: Tor-over-bypass pool (2026-12-25)

- Tor (installed `tor.service`, SOCKS 127.0.0.1:9050) works on SNUC when its TCP egress traverses the transparent proxy/WARP bypass; verified proxy-check-ips on Tor profiles.
- Live pool: 30 WARP profiles (18081..18110) + 20 Tor profiles using SOCKS credential isolation (`socks5://torN:isolate@127.0.0.1:9050#Tor-N`) = 50 profiles, **24 distinct public IPs** observed (`rethinkctl proxy-check-ips`), 0 failed; 20 extra WARP user units 31..50 disabled to reduce overhead, one Tor daemon shared. Auto-rotation 30 min, strict rotation, profile IP checks all active; docs updated and pushed on main; release v0.6.1 assets unchanged/published.


## 22. v0.6.2 single heat map legend, compact Logs rows, blocking restore, privacy docs (2026-12-25)

- Root live config had `adult` false after earlier restore; enabled it and verified real UDP DNS blocking (pornhub/xvideos/doubleclick/googleadservices -> 0.0.0.0, logged; example.com normal). Daemon restart resets counters (explains previous 43 count disappearing); counters are since-start, retained buffers retain recent events.
- Statistics now renders only the Modern heat world map with explicit legend (No contacts / Fewer → More contacts / 1 → max addresses); removed Classic map texture/rendering. Logs rows compacted with min scroll heights (220–300px activity, 240–360px DNS) showing multiple rows at once.
- Home icon redesigned; privacy/leak model documented in README (DoH hides DNS content from local network, proxy hides website destination IP behind WARP/Tor exit, but Cloudflare/WARP/Tor endpoints, volumes/timing, UDP/root daemon traffic, browser fingerprints remain; not full anonymity). Version 0.6.2 released/installed; legacy edits untouched.


## 23. v0.7.1 Bahurupa rebrand + supplied logo/nav icons (2026-12-25)

- Visible product renamed to **Bahurupa** ("many forms"): app ID `io.github.kusal630.Bahurupa`, desktop/metainfo/flatpak/icon names, window title/sidebar/About, web-UI brand string, README/docs/repo URLs and release artifact names `bahurupa_*`. Internal binaries/crates/service/Debian package/iptables chains remain `rethink*`/`RETHINK_*` for upgrade compatibility.
- New app logo from `/home/kusal/Pictures/bahurupa-icon.svg` rendered to 256x256 RGBA (`crates/rethink-app/assets/logo-256.{png,rgba}`), packaged SVG at `packaging/icons/io.github.kusal630.Bahurupa.svg` and `crates/rethinkd/assets/logo.svg`.
- Supplied 9 navigation SVGs translated into exact egui vector strokes in `crates/rethink-app/src/icons.rs` (Home, Firewall, Dns, Bypass, Proxy, Logs, Stats, Configure, About); other icons unchanged.
- Version bumped to 0.7.1; tests updated; `.deb` built/installed; repo renamed `kusal630/bahurupa-linux`; v0.7.1 committed/pushed/tagged/released preserving older releases; legacy Python files untouched.

### v0.7.1 addendum (2026-12-25): correct logo render, Tor-via-WARP rotation reliability, 2.5 h cooldown

- App/window logo re-rendered with `rsvg-convert` from `packaging/icons/io.github.kusal630.Bahurupa.svg` because ImageMagick's built-in SVG renderer lost the radial gradient and produced a mostly-black image. `logo-256.png/rgba` now correct.
- Live Tor loop fixed by `/etc/tor/torrc` `Socks5Proxy 127.0.0.1:18081`: Tor's OR traffic goes to loopback WARP helper directly (loopback exempt from RETHINK_PROXY), so selecting Tor as transparent active no longer loops Tor through itself. Verified active Tor profile HTTPS 200 + rotation Tor->Tor changes IP.
- Timeouts: check_public_ip 12s, loopback/Tor rotation candidate 8s (WARP 4s), rotation deadline 40s, background profile probe 8s. Cooldown cap 2.5h (`MAX_COOLDOWN_SECS=9000`), `cycle_secs` mirrors cap.
- Version 0.7.1 built/installed/pushed/tagged/released; legacy Python edits untouched.

## 24. v0.7.2 bypass armed-state accuracy + Windows CI release (2026-12-25)

- Root cause of "BYPASS ARMED" when bypass not really on: `/api/bypass.active` and `/api/status.bypass.enabled` used only the persisted `bypass.enabled` flag; it could remain true when protection/DNS was off, upstream changed, or activation failed. `POST /api/bypass {"enabled": true}` also just flipped the flag.
- `crates/rethinkd/src/daemon.rs`:
  - `bypass_effective_active` = saved flag && `protected` && `dns.enabled` && DNS listener running && `last_selected == "{kind}:{url}"` of live upstream. `bypass_status` now also exposes `configured`, `dns_listening`, `hijack_active`; `/api/status` bypass enabled uses effective active.
  - `set_protected(false)`, `set_mode` DNS-off, and manual `set_upstream` change away from the selected resolver disarm bypass via `bypass_disable_inner` (proxy/rotation stopped or paused, WireGuard helpers stopped, wg rollback DNS restored; `force_protected` prevents re-enabling protection). `apply_selected` uses raw upstream configure to avoid self-disarm and rolls back config + DNS/proxy runtime on failure.
  - `bypass_update`: validates `enabled` as bool; `enabled:true` persists preferences then runs `bypass_activate` (probe/apply) and restores previous bypass config on failure; `enabled:false` lets `bypass_disable` see true pre-disable state.
  - Fixed flaky `daemon_proxy_profile_ip_probe_reports_duplicates`: `proxy_status` snapshots `profile_ips`, `profile_probe_busy`, `profile_probe_at` under the results lock, and worker clears busy under that lock after recording all results; probe worker panics are caught/logged/recorded as failed probes. This was the actual cause of the v0.7.1 release workflow Linux test failure (Windows/macOS CI jobs passed).
- `crates/rethink-app/src/app.rs`: Bypass/Home wording distinguishes hijack active vs inactive; Disable button shows when `active || configured`.
- Tests: new `daemon_bypass_armed_only_when_actually_active` plus updated rollback fixture; `cargo test --workspace --offline` **49 passed**, 0 warnings. `make smoke`, `make deb` (`dist/bahurupa_0.7.2_amd64.deb`, tarball, SHA256SUMS) pass; desktop/AppStream validation pass.
- Version **0.7.2** in VERSION/Cargo workspace+lock/tests/README/docs/metainfo; `docs/api.md` documents effective `active` and transactional `/api/bypass`. Legacy Python edits under `src/`/`tests/`/`bin/` remain untouched/uncommitted.
- Released/installed: main commit `70a5288` and tag `v0.7.2` pushed; Release workflow run 51779510860 **succeeded** for all four jobs (Linux x86_64, Windows x86_64, macOS arm64, macOS x86_64) and published GitHub release `v0.7.2` with `.deb`, Linux tarball, Windows zip (+sha256), macOS tarballs (+sha256), `SHA256SUMS.txt` preserving older releases. Laptop installed `rethinkd 0.7.2` from `dist/bahurupa_0.7.2_amd64.deb` (service active/enabled, protection ON, bypass effective active true/configured true/hijack_active true, Cloudflare DoH, proxy on, selftest connected=true version=0.7.2 errors=0). README name-meaning sentence removed; legacy Python edits remain untouched/uncommitted.
