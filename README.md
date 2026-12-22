# Rethink Root — Linux edition (Rust)

**System-wide DNS firewall, per-app blocker, transparent proxy and Fortinet/filtered-network bypass toolkit for Linux desktops — a native Rust workspace modelled after the RethinkDNS Android app.**

Rethink Root runs one small daemon that can own DNS for the whole system, installs dedicated `iptables`/`ip6tables` chains for per-app policy, and transparently routes outbound TCP through your own HTTP/SOCKS5 or TLS-wrapped proxy. Everything is controlled from the native desktop app, the local web UI on `127.0.0.1:8777`, or the `rethinkctl` CLI.

* **Daemon**: `rethinkd` — Rust binary (std threads + blocking I/O, no async runtime), ~2.7 MB stripped, about 4 MB idle RSS in standard mode; the GeoIP range table loads lazily only while the Statistics page is open.
* **Desktop app**: `rethink-app` — native `eframe`/`egui` window (no browser, no Python/GTK bindings needed): Home, Firewall, DNS & Blocklists, Fortinet Bypass, Proxy, Logs & Activity, Statistics, Configure, About. Layouts adapt from a 360×320 tile through half/quarter/stacked COSMIC/Pop!_OS tilings to full screen.
* **Web UI**: embedded vanilla HTML/CSS/JS served by the daemon itself — no CDN, no build step, works offline.
* **CLI**: `rethinkctl` — terminal parity for every feature including `bypass`.
* **Packaging**: `.deb` + systemd unit running with only `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW`, AppStream metainfo, desktop/icon assets and a Flatpak standard-mode manifest for COSMIC Store/Flathub metadata review.
* Apache-2.0 licensed. No Python runtime is required by the Rust binaries.

> The earlier Python implementation under `src/` and `bin/` is kept untouched as a reference; the Rust workspace in `crates/` is the shipping implementation.

---

## What it does

| Layer | How | What you get |
| --- | --- | --- |
| **DNS filtering** | UDP+TCP server on `127.0.0.1:5300` (+ `127.0.0.42:53` when privileged), all port-53 traffic nat-redirected into it | ad / tracker / malware / social / gambling / adult / crypto lists, per-domain block & allow, sinkhole / NXDOMAIN / SERVFAIL / REFUSED replies, live query log |
| **Encrypted DNS** | DoH (RFC 8484) + DoT (RFC 7858) over rustls with bootstrap IPs for well-known resolvers | system / plain / DoH / DoT upstreams; custom resolvers |
| **Fortinet bypass** | Probes DoH/DoT/plain candidates, auto-selects the first working resolver, enables encrypted DNS + port-53 hijack; custom DoH/DoT endpoints | `rethinkctl bypass probe\|activate`, API and UI page; honest limitations listed in the app |
| **Per-app firewall** | `RETHINK_APPS` chain jumped from `OUTPUT`, matched on `owner --uid-owner` | allow-list or block-list policy, per-app counters, app discovery from `/proc` |
| **Transparent proxy** | `RETHINK_PROXY` chain REDIRECTs outbound TCP to a local listener which dials via your proxy | HTTP CONNECT, SOCKS5, and TLS-wrapped `https` / `socks5s` on TCP/443; LAN/domain bypass rules |
| **Activity & stats** | in-memory rolling hour + 24h | queries/min series, top blocked domains, DNS/firewall/proxy event feed, GeoIP country/ASN stats |

Everything is undoable: `rethinkctl off` or the UI switch removes our chains/jumps and leaves the rest of your firewall untouched, because rules only live in our own chains.

## Build & test

Requires Rust (1.85+; built with 1.95) and Cargo. X11 and Wayland clients are loaded dynamically by the GUI at runtime.

```bash
cargo build --release -p rethinkd -p rethinkctl -p rethink-app
cargo test --workspace        # core unit tests + live dry-run API/CLI/headless UI tests
make smoke                    # boots dry-run daemon, checks API/UI/CLI/selftest, no display needed
make deb                      # builds dist/rethinkd_<ver>_amd64.deb + source tarball + SHA256SUMS
```

Unprivileged development:

```bash
TMP=/tmp/rethink-dev && mkdir -p "$TMP"
./target/release/rethinkd --dry-run --config "$TMP/config.json" &
RETHINK_CONFIG="$TMP/config.json" ./target/release/rethinkctl status
RETHINK_CONFIG="$TMP/config.json" ./target/release/rethink-app --selftest 5   # headless, no window
RETHINK_CONFIG="$TMP/config.json" ./target/release/rethink-app               # native window
RETHINK_CONFIG="$TMP/config.json" ./target/release/rethink-app --ui          # print/open web UI URL
```

`--dry-run` never spawns `iptables`; DNS/proxy still bind on the configured high ports. The config path comes from `RETHINK_CONFIG` or `--config`, else `/etc/rethinkd/config.json` as root or `~/.config/rethinkd/config.json`. The API token lives next to the config in `token` (0640).

## Install (Debian/Ubuntu)

```bash
make deb
sudo dpkg -i dist/rethinkd_0.2.0_amd64.deb
sudo apt-get install -f        # pulls in iptables / xdg-utils if needed
```

The postinst creates a `rethinkd` system user, enables `rethinkd.service`, adds the installing user to the `rethinkd` group and copies the API token to `~/.config/rethinkd/token` so the app/CLI work before your next login.

Then launch **Rethink Root** from your app grid or terminal:

```bash
rethink-app                   # native Rust eframe/egui app
rethink-root-ui               # opens http://127.0.0.1:8777/?token=…
rethinkctl ui --open          # same, from the CLI
rethinkctl status
```

### First run, admin mode and autostart

The native app shows a **Set up administrator mode** action on Home. It asks for
admin approval through the desktop policy agent (`pkexec`/polkit), then installs
`rethinkd` as a system service and enables it at boot:

```bash
rethinkctl setup              # prompt for admin, install/enable the system service
rethinkctl setup --standard   # no prompt: per-user login autostart, limited mode
rethinkctl autostart on|off|status
```

If approval is declined or no policy agent is available, setup falls back to a
per-user autostart and the app clearly reports **Standard mode (limited)**. In
that mode DNS filtering works on the configured high port, but the daemon cannot
own iptables or bind port 53, so system-wide hijack and per-app blocking are
unavailable. Nothing is silently claimed as protected: the API/UI expose
`privileged`, `limited`, `admin_available`, `dry_run`, `platform` and `features`.

The `.deb` post-install path enables the root service directly; the app prompt is
for builds launched from a checkout or installed without root.

### Release downloads

Pushing a `v*` tag (or manually running the **Release** GitHub Actions workflow
with a tag) builds and publishes:

- Linux x86_64: `rethinkd_<version>_amd64.deb`, `rethinkd_<version>_linux_amd64.tar.gz`, `SHA256SUMS.txt`
- Windows x86_64: `rethinkd_<version>_windows_x86_64.zip` (+ `.sha256`)
- macOS: `rethinkd_<version>_macos_arm64.tar.gz` and `rethinkd_<version>_macos_x86_64.tar.gz` (+ `.sha256`)

Existing releases are updated in place (assets re-uploaded), never deleted. The source
tarball builds the Rust workspace with `cargo build --release -p rethinkd -p rethinkctl -p rethink-app`.
The Linux `.deb` remains the primary supported package.

### Windows & macOS (limited mode)

The workspace compiles natively on Windows and macOS (`cargo build --release -p rethinkd -p rethinkctl -p rethink-app`),
where `status.platform` reports `windows` or `macos`. DNS filtering on the configured
high port (default `127.0.0.1:5300`) and encrypted upstreams (DoH/DoT) work; the
iptables kernel firewall, port-53 hijack and transparent proxy redirection are
Linux-only, so those features report unavailable, `--dry-run` remains a safe no-op,
and the daemon runs in **standard (limited)** mode. On Windows the config lives in
`%APPDATA%\rethinkd\config.json`; `rethinkctl setup`/`autostart` explain that admin
setup is Linux-only.

### Responsive tiling and low resource use

The UI is designed for COSMIC/Pop!_OS tiling and small windows: the sidebar becomes
a scrollable top tab bar below 900×640, cards and metric grids reflow, long rows
wrap instead of clipping, banners/toasts stay in normal flow rather than floating
over content, and the minimum window is 360×320. No page scrolls horizontally.
The daemon uses blocking sockets with wake-on-shutdown (no idle polling), and the
GeoIP database is loaded only for the Statistics page, so leaving the app on Home
does not pull the 44 MB IP-to-ASN dump into RAM.

## rethinkctl

```text
rethinkctl status                       # uptime, DNS stats, firewall & proxy state
rethinkctl setup [--standard] [--dry-run]  # install + enable system service (admin prompt) or per-user fallback
rethinkctl autostart on|off|status      # per-user login autostart for standard mode
rethinkctl on | off                     # protection switch
rethinkctl block <domain>               # block a domain (allow / unblock to undo)
rethinkctl allow <domain>
rethinkctl unblock <domain>
rethinkctl app list                     # per-app firewall rules
rethinkctl app block|allow|reset <uid>
rethinkctl set-policy allow|block
rethinkctl list                         # blocklist status
rethinkctl refresh                      # re-download enabled lists
rethinkctl test <domain>                # check a domain against the active lists
rethinkctl dns                          # DNS settings
rethinkctl upstream system|doh|dot|plain [url]
rethinkctl blockmode [sinkhole|nxdomain|servfail|refused]
rethinkctl mode [both|dns|firewall]
rethinkctl proxy                        # proxy settings (JSON)
rethinkctl proxy-set http|socks5|https|socks5s <host> <port> [user]
rethinkctl proxy-on | proxy-off
rethinkctl log [-n N]                   # tail the DNS query log
rethinkctl bypass status                # Fortinet bypass status + probe results
rethinkctl bypass probe [--full] [--apply]
rethinkctl bypass activate              # probe if needed, apply encrypted DNS + hijack
rethinkctl bypass on | off
rethinkctl bypass set <key> <value>
rethinkctl ui [--open]
rethinkctl token [--rotate]
```

## Fortinet / filtered-network bypass (honest scope)

`rethinkd` probes DoH endpoints over TCP/443 and DoT over TCP/853, picks the first working encrypted resolver, and switches the system resolver to it while keeping DNS filtering + port-53 hijack active. Bootstrap IPs let it reach well-known resolvers even when local DNS is poisoned; custom DoH/DoT endpoints can be configured when public ones are blocklisted. The proxy's `https`/`socks5s` modes wrap the proxy handshake in TLS on port 443.

This is standards-based circumvention (encrypted DNS + user-controlled proxy), **not** exploit code. It **cannot** defeat full TLS deep inspection with a trusted CA, default-deny egress, all encrypted-DNS endpoints being blocked, or ECH stripping/blocking (the client does not use ECH). Fortinet CVEs are not used. DPI-resistant tunnels (Xray/VLESS+REALITY, Shadowsocks, obfs4) remain external tools. See [`docs/research-fortinet-bypass.md`](docs/research-fortinet-bypass.md) for sources, mechanisms and limitations.

## API & web UI

The loopback HTTP API is documented in [`docs/api.md`](docs/api.md) (v0.2). All `/api/*` routes except `/api/session` require `X-Auth-Token` or the `rethink_token` cookie. Bypass routes: `GET/POST /api/bypass`, `POST /api/bypass/probe`, `POST /api/bypass/activate`, `POST /api/bypass/disable`. Static web UI assets are embedded in the daemon binary.

## Repository layout

```text
Cargo.toml                  Rust workspace (version 0.2.0)
crates/rethink-core/        library: config, activity, dns (wire/upstream/server),
                            blocklists, http_client (rustls), firewall, proxy, geo,
                            bypass, client, util
crates/rethinkd/            daemon binary + HTTP API + embedded web UI
crates/rethinkctl/          CLI binary
crates/rethink-app/         native eframe/egui GUI + headless --selftest
src/rethinkd/ui/            web UI assets embedded into rethinkd
docs/api.md                 HTTP API contract
docs/research-fortinet-bypass.md  research, sources, limitations
packaging/, systemd/        packager, smoke test, desktop entries, unit file
src/, bin/, tests/          legacy Python implementation retained for reference
AGENTS.md                   single-file project handoff for coding agents
```

## Notes

* Root/CAP_NET_ADMIN is required for real `iptables`/`ip6tables` and binding port 53; without it the daemon still filters on high ports and reports firewall errors honestly.
* `rethink-app --selftest [N]` runs headless against a running daemon, prints `rethink-selftest: connected=... pages=... trunc=0 keys=... errors=0`, and exits without opening a window — used by `make smoke` and CI.
