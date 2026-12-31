# Bahurupa — Linux edition (Rust)

**System-wide DNS firewall, per-app blocker, transparent proxy and encrypted DNS / filtered-network bypass toolkit for Linux desktops — a native Rust workspace inspired by modern Android DNS firewall apps.**

🌐 **[Website and downloads](https://kusal630.github.io/bahurupa-linux/)**

> **Platform support:** Linux is the primary supported platform. Windows and macOS builds run in [limited mode](#windows--macos-limited-mode): the firewall, port-53 hijack and transparent proxy are Linux-only.

Bahurupa runs one small daemon that can own DNS for the whole system, installs dedicated `iptables`/`ip6tables` chains for per-app policy, and transparently routes outbound TCP through your own HTTP/SOCKS5 or TLS-wrapped proxy. Everything is controlled from the native desktop app, the local web UI on `127.0.0.1:8777`, or the `rethinkctl` CLI.

* **Daemon**: `rethinkd` — Rust binary (std threads + blocking I/O, no async runtime), ~2.7 MB stripped, about 4 MB idle RSS in standard mode; the GeoIP range table loads lazily only while the Statistics page is open.
* **Desktop app**: `rethink-app` — native `eframe`/`egui` window (no browser, no Python/GTK bindings needed) with bundled Inter and JetBrains Mono typography: Home, Applications, Firewall, DNS & Blocklists, Unrestricted Network, Proxy, Logs & Activity, Statistics, Configure, About. Layouts adapt from a 360×320 tile through half/quarter/stacked COSMIC/Pop!_OS tilings to full screen.
* **Web UI**: embedded vanilla HTML/CSS/JS served by the daemon itself — no CDN, no build step, works offline.
* **CLI**: `rethinkctl` — terminal parity for every feature including `bypass`.
* **Packaging**: `.deb` + systemd unit running with only `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`, `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` (the last two only for local `/proc` socket→application attribution, including other desktop users’ processes and systemd-resolved varlink clients), AppStream metainfo, one canonical `io.github.kusal630.Bahurupa.desktop` launcher plus `rethinkd-web.desktop` (the legacy duplicate `rethinkd.desktop` is removed on upgrade), desktop/icon assets, optional `rethink-warp-helper` for Tor/opt-in WARP exit pools, `rethink-wg-helper` auto-install for WireGuard `.conf` imports, and a Flatpak standard-mode manifest for COSMIC Store/Flathub metadata review.
* Apache-2.0 licensed. No Python runtime is required by the Rust binaries.

> The earlier Python implementation under `src/` and `bin/` is kept untouched as a reference; the Rust workspace in `crates/` is the shipping implementation.

---

## What it does

| Layer | How | What you get |
| --- | --- | --- |
| **DNS filtering** | UDP+TCP server on `127.0.0.1:5300` (+ `127.0.0.42:53` when privileged), all port-53 traffic nat-redirected into it | ad / tracker / malware / social / gambling / adult / crypto lists with descriptions, auto-fetch when enabled or missing at startup, one-click preset lists (HaGeZi, OISD, Phishing Army, StevenBlack), custom URL lists with format auto-detection, per-domain block & allow with `*.wildcard` and `re:<regex>` rules, local DNS rewrites, sinkhole / NXDOMAIN / SERVFAIL / REFUSED replies, live query log |
| **Encrypted DNS** | DoH (RFC 8484) + DoT (RFC 7858) over rustls with bootstrap IPs for well-known resolvers | system / plain / DoH / DoT upstreams; custom resolvers |
| **Unrestricted Network** | Probes DoH/DoT/plain candidates, auto-selects the first working resolver, enables encrypted DNS + port-53 hijack; optional Tor-default helper (`rethink-warp-helper`) and opt-in WARP/MASQUE HTTP/2 exits over TCP/443 when SNI/category filtering blocks sites | `rethinkctl bypass probe\|activate`, API and UI page; distinguishes configured-but-unprobed state from verified probe results instead of claiming “armed” with no reachable resolver; Tor default 40 slots, WARP explicit opt-in with Cloudflare data disclosure; honest limitations listed in the app |
| **Applications page** | Dedicated tab to select any running or installed app and inspect its network activity | per-app allowed/blocked DNS query counts, recent allowed and blocked queries with originating app attribution, inline **Block** / **Unblock** actions for individual domains, recent proxy/firewall events, per-app privacy preset, firewall allow/block/reset, and separate **DNS / firewall / proxy / DNS-hijack** bypass permissions (or bypass all layers at once) — all under one page |
| **Per-app firewall** | `RETHINK_APPS` chain jumped from `OUTPUT`, matched on `owner --uid-owner` | allow-list or block-list policy, per-app counters, full application discovery from `/proc` plus installed system/user/Flatpak/Snap `.desktop` entries (enforcement stays per UID), optional QUIC/UDP-443 block, IPv4/IPv6 destination denylist, per-app connection/process monitor (`/api/apps/usage`) |
| **Custom firewall rules** | User-defined rulesets combining apps, domains (`*.wildcard`, `re:regex`), destination IP/CIDRs, ports and protocol | Rules are selectable/enabled per rule, enforced in the DNS matcher, transparent proxy and `RETHINK_APPS` iptables chain with `rethink-rule:<id>` comments; blocked queries and packets are attributed to the rule and shown under it in Firewall and Applications, and any blocked query can be allowed per-domain to grant higher privilege (`rethinkctl firewall list/add/update/enable/disable/delete`, API `/api/firewall/rules`) |
| **Transparent proxy** | `RETHINK_PROXY` chain REDIRECTs outbound TCP to a local listener which dials via your proxy | HTTP CONNECT, SOCKS5, and TLS-wrapped `https` / `socks5s` on TCP/443; LAN/domain bypass rules; configurable redirect-exempt CIDRs (defaults cover WARP endpoints so local tunnel helpers never loop) |
| **Tailscale private networks** | Exempts `tailscale0`, `100.64.0.0/10`, `fd7a:115c:a1e0::/48` and MagicDNS (`100.100.100.100:53`, `fd7a:115c:a1e0::53`) from DNS hijack, proxy redirect and app firewall; enables IPv4/IPv6 forwarding best-effort and persists it via the `.deb` | Tailnet peers/MagicDNS stay reachable even under strict filtering; live sysctl changes require root approval (`sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1`) |
| **Public-IP rotation** | Cycles round-robin through saved proxy profiles and verifies the exit public IP through each tunnel | Manual “Rotate IP” action + timed automatic rotation (1 s–30 days); **strict**: rotation selects only a genuinely fresh public IP that differs from the current IP and whose profile/IP is not in the cooldown pool — it probes cooled-down profiles too (so changed WARP IPs are noticed) but never silently reuses a previous IP and fails honestly when none is fresh; skips dead endpoints/siblings; probes every saved profile to list its observed public IP and report duplicate/shared IPs honestly; per-exit **Use again / Clear cooldown / Clear all cooldowns** controls (API `POST /api/proxy/rotation/release`, CLI `proxy-release`) let you explicitly make an IP/profile available again; **`proxy-dedupe`** keeps one WARP exit per unique public IP and replaces removed duplicate WARP profiles with extra credential-isolated Tor profiles (API `POST /api/proxy/profiles/dedupe`) |
| **Activity & stats** | persisted rolling hour + 24h (`0600` local state files) | queries/min series, top blocked domains plus “Top requested domains — allowed & blocked” with allowed/blocked counts and originating application attribution for both allowed and blocked lookups (best-effort `/proc` socket lookup on Linux; blocked proxy SNI/Host rejects included), DNS/firewall/proxy/system event feed with per-event `app` badge and separately retained blocked entries, independent scroll panes, inline **Block domain** actions from Logs/DNS rows, Home **All logs** scoped to the clicked query, mode-aware logging (DNS queries pause in firewall-only mode; firewall drop events appear as activity), GeoIP country/ASN stats. Query logs, activity events, statistics and app-usage samples survive daemon restarts and package updates. When the transparent proxy is enabled, QUIC (UDP/443) is dropped so browsers fall back to TCP, and TLS SNI / HTTP Host is checked against the same enabled blocklists (including Adult content) so apps using their own DoH cannot bypass DNS-list blocking. |

Everything is undoable: `rethinkctl off` or the UI switch removes our chains/jumps and leaves the rest of your firewall untouched, because rules only live in our own chains.

### Startup, failure and cleanup safety

Stopping, crashing, failing to start, restarting or uninstalling Bahurupa never leaves
the laptop without internet:

* DNS, transparent proxy and API listeners are bound **before** any `iptables`/`ip6tables`
  redirect is installed. If a configured port is occupied, the daemon exits with an
  explicit error naming the listener and setting (`dns.listen`, `proxy.local_port` or
  `settings.listen`), and any partially applied rules are rolled back.
* Redirect rules are only emitted for listeners that are actually bound; runtime apply
  failures roll back instead of blackholing traffic.
* DNS stop joins listener and worker threads, drains the queued-jobs list and resets
  lifecycle state before restarting, and bind retries briefly on `EADDRINUSE`. This
  fixes Unrestricted Network activation/rollback failures such as
  `cannot bind 127.0.0.1:5300: Address already in use`.
* Shutdown removes our jumps, flushes and deletes our own chains, and is idempotent.
  The systemd unit also runs `ExecStopPost=/usr/bin/rethinkd --cleanup --config /etc/rethinkd/config.json`,
  and the `.deb` prerm/postrm/postinst scripts run the same cleanup on upgrade, removal
  and purge. A per-config instance lock stops two daemons from fighting over the same
  config, and `rethinkd --cleanup [--dry-run]` lets you clear stale rules manually.
* Only our own `RETHINK_*` chains and jumps are touched; the rest of the firewall is
  left alone.

## Build & test

Requires Rust (1.85+; built with 1.95) and Cargo. X11 and Wayland clients are loaded dynamically by the GUI at runtime.

```bash
cargo build --release -p rethinkd -p rethinkctl -p rethink-app
cargo test --workspace        # core unit tests + live dry-run API/CLI/headless UI tests
make smoke                    # boots dry-run daemon, checks API/UI/CLI/selftest, no display needed
make deb                      # builds dist/bahurupa_<ver>_amd64.deb + source tarball + SHA256SUMS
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
sudo dpkg -i dist/bahurupa_0.11.0_amd64.deb
sudo apt-get install -f        # pulls in iptables / xdg-utils if needed
```

The postinst creates a `rethinkd` system user, enables `rethinkd.service`, adds the installing user to the `rethinkd` group and copies the API token to `~/.config/rethinkd/token` so the app/CLI work before your next login.

Then launch **Bahurupa** from your app grid or terminal:

```bash
rethink-app                   # native Rust eframe/egui app
rethink-root-ui               # opens http://127.0.0.1:8777/?token=…
rethinkctl ui --open          # same, from the CLI
rethinkctl status
```

### First run, admin mode and autostart

On first launch the app offers to install `rethinkd` as a root systemd service and
asks for administrator approval **once** through the desktop policy agent
(`pkexec`/polkit). Once granted, the service is enabled and starts at every boot/login
without another password prompt; the native UI itself still runs as your normal user
and talks to the privileged daemon over the authenticated loopback API. The decision
is remembered per user in `$XDG_CONFIG_HOME/rethinkd/ui-state.json` (`granted` or
`declined`), so the app never re-prompts automatically at login.

The **Configure → Root service & start at login** section shows the root service and
standard-mode login autostart states with explicit on/off controls. Both can be
changed at any time from the UI, API or CLI:

```bash
rethinkctl setup              # prompt for admin, install/enable the root system service
rethinkctl setup --standard   # no prompt: per-user login autostart, limited mode
rethinkctl root-autostart on|off|status  # toggle root service boot start (asks admin if needed)
rethinkctl autostart on|off|status       # per-user standard-mode login autostart
```

If approval is declined, the app does not ask again automatically and starts the
standard per-user daemon; DNS filtering still works on the configured high port, but
the daemon cannot own iptables or bind port 53, so system-wide hijack and per-app
blocking are unavailable. You can enable root or standard login autostart later from
Configure. Nothing is silently claimed as protected: the API/UI expose `privileged`,
`limited`, `admin_available`, `dry_run`, `platform`, `features` and detailed
`service` root/user state.

Turning **root boot autostart off** disables the systemd unit for future boots without
stopping the running protected daemon; stopping protection itself is still the
separate protection switch. The `.deb` post-install path also enables the root service
directly, and the package ships the privileged unit (`CAP_NET_ADMIN`,
`CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`, plus `CAP_SYS_PTRACE` and
`CAP_DAC_READ_SEARCH` for local `/proc` socket→app attribution).

### Release downloads

Pushing a `v*` tag (or manually running the **Release** GitHub Actions workflow
with a tag) builds and publishes:

- Linux x86_64: `bahurupa_<version>_amd64.deb`, `bahurupa_<version>_linux_amd64.tar.gz`, `SHA256SUMS.txt`
- Windows x86_64: `bahurupa_<version>_windows_x86_64.zip` (+ `.sha256`)
- macOS: `bahurupa_<version>_macos_arm64.tar.gz` and `bahurupa_<version>_macos_x86_64.tar.gz` (+ `.sha256`)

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

## DNS blocklists and presets

Open **DNS & Blocklists** in the native app (or `GET /api/blocklists`) to see each
category with its description and domain count. Built-in categories are refreshed in the
background at daemon start when missing, and enabling an empty category fetches it
automatically, so counts populate without a manual refresh. The app also lists selectable
preset lists (HaGeZi PRO mini, HaGeZi Threat Intelligence mini, Phishing Army, HaGeZi
NSFW/Social/Gambling mini, OISD Big, StevenBlack Fake News) with **Add / enable / remove**
controls, mirroring the preset list picker style of modern DNS firewall apps. Custom URL lists accept hosts,
plain-domain, dnsmasq, wildcard (`*.domain`) and Adblock-style (`||domain^`) formats via
automatic detection; adding a URL that is already present reuses the existing entry.
Use **Test a domain** or `rethinkctl test <domain>` to check `domain:block`, `domain:allow`,
built-in, category and custom-list matches.

## WireGuard / Proton VPN `.conf` import

Open **Proxy → Import WireGuard .conf** in the app (or `POST /api/proxy/import-wireguard`
with `{text, filename, name?, country?, activate?}`). Proton VPN and other plain WireGuard
client configs (`[Interface]` + `[Peer]`) are parsed and validated, then stored as a
sanitized `0600` config under the daemon's private `wireguard/` directory — private keys
never appear in JSON config, API status, exports or CLI output. Tunnels run as loopback
SOCKS5 via the pinned MIT `wireproxy` helper. If the helper is not installed yet, importing
or activating automatically runs the packaged `rethink-wg-helper install` through the
root daemon (or use the **Install helper now** button / `POST /api/proxy/wireguard/helper`);
no terminal command is needed from the user once the `.deb` is installed. Activation is
verified end-to-end through the tunnel; if the local firewall blocks WireGuard UDP (for
example on FortiGate Wi-Fi), the profile is saved inactive and the working exit is kept.

## rethinkctl

```text
rethinkctl status                       # uptime, DNS stats, firewall & proxy state
rethinkctl setup [--standard] [--dry-run]  # install + enable system service (admin prompt) or per-user fallback
rethinkctl root-autostart on|off|status  # root service boot autostart
rethinkctl autostart on|off|status      # per-user login autostart for standard mode
rethinkctl on | off                     # protection switch
rethinkctl block <domain|*.domain|re:regex>   # block a domain rule (allow / unblock to undo)
rethinkctl allow <domain|*.domain|re:regex>
rethinkctl unblock <domain|*.domain|re:regex>
rethinkctl rewrite <domain|*.domain> <ip>     # local DNS A/AAAA rewrite (rewrite list | unrewrite <domain>)
rethinkctl app list                     # per-app firewall rules
rethinkctl app block|allow|reset <uid>
rethinkctl app usage                    # per-app connection/process monitor
rethinkctl firewall list                # custom firewall rules and what each blocked
rethinkctl firewall add <name> [--action block|allow] [--app UID] [--domain D] [--ip CIDR] [--port P] [--protocol any|tcp|udp]
rethinkctl firewall enable|disable|delete <id>
rethinkctl quic on|off|status           # block outbound QUIC (UDP/443)
rethinkctl ipblock list|add|remove      # destination IP/CIDR denylist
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
rethinkctl proxy-ip [--direct]          # show observed public IP (direct or via proxy)
rethinkctl proxy-rotate                 # rotate to next verified proxy exit
rethinkctl proxy-release <ip|profile> [--use] | --all  # release a cooldown entry (optionally switch now)
rethinkctl proxy-dedupe                 # keep one WARP per unique public IP; replace duplicates with Tor profiles
rethinkctl proxy-auto on|off|status [--every-min N | --every-sec N]
rethinkctl log [-n N]                   # tail the DNS query log
rethinkctl bypass status                # DNS bypass status + probe results
rethinkctl bypass probe [--full] [--apply]
rethinkctl bypass activate              # probe if needed, apply encrypted DNS + hijack
rethinkctl bypass on | off
rethinkctl bypass set <key> <value>
rethinkctl ui [--open]
rethinkctl token [--rotate]
```

## Encrypted DNS / filtered-network bypass (honest scope)

`rethinkd` probes DoH endpoints over TCP/443 and DoT over TCP/853, picks the first working encrypted resolver, and switches the system resolver to it while keeping DNS filtering + port-53 hijack active. Bootstrap IPs let it reach well-known resolvers even when local DNS is poisoned; custom DoH/DoT endpoints can be configured when public ones are blocklisted. The proxy's `https`/`socks5s` modes wrap the proxy handshake in TLS on port 443.

This is standards-based circumvention (encrypted DNS + user-controlled proxy/tunnel), **not** exploit code. It **cannot** defeat full TLS deep inspection with a trusted CA, default-deny egress, all encrypted-DNS/tunnel endpoints being blocked, or ECH stripping/blocking (the client does not use ECH). Vendor-specific exploits or CVEs are not used. See [`docs/research-dns-bypass.md`](docs/research-dns-bypass.md) for sources, mechanisms and limitations, and [`docs/dns-bypass-v2.md`](docs/dns-bypass-v2.md) for the 2026 FortiOS control review, design notes and roadmap. Use it only on networks you own or are authorized to use; see [Responsible use, legal and third-party notices](#responsible-use-legal-and-third-party-notices).

### Exit-pool helper: Tor by default, optional Cloudflare WARP

`rethink-warp-helper` is an optional helper bundled in the `.deb` for building
a local exit pool for public-IP rotation. **Tor is the default and needs no
third-party account or TOS acceptance. Cloudflare WARP is opt-in only and is
never enabled automatically.**

* **Defaults:** `auto` (default) uses Tor when Tor works and never provisions
  WARP unless you explicitly pass `--accept-tos`; if Tor is unavailable it fails
  with guidance instead of silently enabling WARP. `tor` provisions
  **40 credential-isolated Tor slots** (2..64, `--tor-count`/`--count`).
  `warp` (explicit `--backend warp --accept-tos`) provisions **20 WARP slots**.
  `both` (explicit `--backend both --accept-tos`) provisions **40 Tor + 20 WARP**
  unless overridden with `--tor-count`/`--warp-count`/`--count`.
* **Tor default setup** (local Tor SOCKS listener on `127.0.0.1:9050`):

```bash
rethink-warp-helper install                 # Tor-only default: 40 isolated slots
TOR_UID=$(id -u debian-tor 2>/dev/null || id -u tor 2>/dev/null || echo 124)
rethinkctl proxy-exempt-uids "$TOR_UID"
rethinkctl proxy-import --replace - < ~/.local/share/rethink-warp/proxies.txt
rethinkctl proxy-on
rethinkctl proxy-auto on --every-min 30
rethink-warp-helper status                  # backend, service state, exit IPs
```

* **Tor bridges / obfs4 (optional, for networks that block plain Tor):** the
  helper does not bundle bridges, `obfs4proxy` or other pluggable transports
  and cannot defeat deep packet inspection by itself. Install your
  distribution's Tor pluggable-transport package (for example `obfs4proxy`),
  obtain bridges from the Tor Project's bridge distribution, and configure Tor
  in `/etc/tor/torrc` before restarting `tor` and running the helper, e.g.:

```text
UseBridges 1
ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy
Bridge obfs4 <bridge-ip>:<port> <fingerprint> cert=<cert> iat-mode=0
```

  Confirm Tor reaches an exit (`rethink-warp-helper status` or
  `curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/`), then
  rerun `rethink-warp-helper install`. On networks where Tor itself is blocked,
  either use bridges or explicitly opt into WARP (below).

* **Opt-in Cloudflare WARP (20 slots) or combined pool (40 Tor + 20 WARP):**

> **Cloudflare WARP data disclosure.** WARP traffic is TLS-encrypted in transit
> (MASQUE over HTTP/2 on TCP/443) from your machine to Cloudflare, where it is
> decrypted before exiting to the Internet. Cloudflare can observe your source
> IP, visited destinations and DNS names, and traffic volumes/timing metadata,
> and may log or retain it according to Cloudflare's own policies and terms.
> WARP is **not** an anonymity service; Bahurupa does **not** claim Cloudflare
> cannot see or log your metadata. Only pass `--accept-tos` (required for
> `--backend warp`/`both` and for any auto-provisioning of WARP) after you have
> reviewed and accepted Cloudflare's WARP terms and privacy policy for your
> intended use. The helper prints this disclosure before provisioning WARP.

```bash
# WARP only (opt-in, requires --accept-tos and disclosure review)
rethink-warp-helper install --backend warp --accept-tos --warp-count 20

# Or combined 40 Tor + 20 WARP (opt-in, requires --accept-tos)
rethink-warp-helper install --backend both --accept-tos

rethinkctl proxy-import --replace - < ~/.local/share/rethink-warp/proxies.txt
rethinkctl proxy-on
rethinkctl proxy-auto on --every-min 30
```

`rethink-warp-helper` is provided by the `.deb` (not required for normal
filtering/DNS/proxy use) and can be removed with `rethink-warp-helper uninstall`.
It accepts Cloudflare's WARP terms on your behalf only with `--accept-tos`, pins
the `usque` v5.0.0 download by SHA-256, generates per-install random Tor
isolation credentials (no deterministic global usernames), stores credentials in
`~/.local/share/rethink-warp` (0600), and installs a 5-second network/user-service
watchdog that restarts stale WARP slots after a Wi-Fi/route change. Enable
`sudo loginctl enable-linger "$USER"` if you want the helper units to start at
boot before login.

**Duplicate IPs are honest reality:** Cloudflare may give several WARP devices
the same public IP (on one filtered network, 50 WARP slots collapsed to only 5
distinct exit IPs), and some Tor exits can be unreachable on filtered networks
(rotation skips dead endpoints). **Tor over the bypass path:** because the
transparent proxy carries the local Tor daemon's TCP through the Unrestricted
Network/WARP tunnel, Tor works over the bypass path too; using Tor's SOCKS
username/password circuit isolation
(`socks5://torN:isolate@127.0.0.1:9050#Tor-N`) gives one distinct Tor exit per
saved profile. Earlier live testing with a 30-slot WARP + 20-slot Tor pool
observed **24 distinct public IPs across 50 profiles**; current defaults are
40 Tor slots, 20 WARP slots, or 40+20 for `both`. Tor profiles share the single
low-RAM `tor` daemon (no extra processes per profile). The helper and
`GET /api/proxy` report the distinct count, each saved profile's observed public
IP, and duplicate/shared-IP groups (`rethinkctl proxy-check-ips` lists the pool
from the terminal; the Proxy page probes automatically and shows per-row
`public IP` / `duplicate` badges); they never claim unique exits when the network
exposes fewer. `rethinkd` strict rotation never treats duplicate-IP slots as
separate exits: it rejects the current IP, any IP in the pool cooldown and any
profile in cooldown, and if every reachable exit is cooled down, duplicates the
current IP or is unreachable it fails honestly with “no fresh public IP
available” (`reused:false`) rather than silently reusing a previous IP. Clear a
cooldown explicitly with `rethinkctl proxy-release` / the Proxy page controls
only if you accept reusing that IP. Reconnecting a slot can change its exit IP
over time; more devices increase the chance of more distinct IPs, but no client
can force Cloudflare or the Tor network to assign a unique IP per connection.

Why it works and what it does **not** do:

- WARP MASQUE rides inside normal TLS/HTTP/2 to TCP/443, so it survives SNI/category
  blocking as long as Cloudflare's WARP endpoints are reachable. Multiple WARP
  endpoints yielded distinct exits for real timed rotation; in live testing 30 WARP
  slots produced 5 distinct public IPs and 20 credential-isolated Tor profiles
  (carried through the bypass tunnel) produced 19+ more, for 24 distinct public IPs
  observed live among 50 profiles (it then refuses instead of reusing an IP).
  Any cooldown entry can be released explicitly from the Proxy page or with
  `rethinkctl proxy-release`. Tor slots use per-install random SOCKS credentials for
  `IsolateSOCKSAuth`, so separate installs do not share a deterministic isolation
  namespace; WARP devices are individually registered. Neither client can force the
  shared Tor/Cloudflare exit networks to hand out unique IPs per slot, so duplicates are
  measured and reported instead of hidden.
- The local helper dials public WARP endpoints. `proxy.exempt_cidrs` defaults to
  `162.159.192.0/20`, `188.114.96.0/22`, `2606:4700:103::/48`; their traffic RETURNs before
  the iptables REDIRECT, preventing an infinite loop into our own proxy. Any other local
  tunnel helper dialing public endpoints needs its endpoint CIDRs added (Proxy page in the
  native app or `POST /api/proxy`).
- The transparent proxy relays **TCP** (HTTP/HTTPS). UDP/QUIC is not proxied, though
  browsers fall back to TCP when UDP is blocked. This cannot guarantee access against
  full TLS deep inspection with a trusted CA, default-deny egress that blocks Cloudflare,
  ECH blocking, or WARP being blocklisted. Site-level blocks (HTTP 403 from the site's
  own WAF) and CAPTCHAs remain the site's decision, not a tunnel failure.
- Verified live on a filtered Wi-Fi network (2026-12-24): plain user `curl` reached
  sampled HTTPS test hosts while direct root traffic to categorised sites timed out.
  Timed auto-rotation fired after ~18 s in a 20 s test, changing the exit IP while
  HTTPS stayed reachable; the production schedule is 5 minutes.

## Tailscale private networks

Bahurupa keeps Tailscale private networking reachable while DNS filtering,
transparent proxying or per-app firewall policy is active:

* **Firewall/DNS exemptions:** `tailscale0`, the Tailscale CGNAT range
  `100.64.0.0/10`, the Tailscale IPv6 ULA range `fd7a:115c:a1e0::/48` and
  MagicDNS endpoints `100.100.100.100:53` / `fd7a:115c:a1e0::53` return before
  DNS hijack, transparent-proxy REDIRECT and app-firewall drops. The proxy's
  default `proxy.exempt_cidrs` also includes the Tailscale ranges.
* **Forwarding sysctls:** private subnet routers / exit-node reachability needs
  `net.ipv4.ip_forward=1` and `net.ipv6.conf.all.forwarding=1`. The daemon tries
  to enable both best-effort when applying firewall rules and logs a warning with
  the exact command if it lacks permission. The `.deb` postinst persists them in
  `/etc/sysctl.d/99-bahurupa-tailscale.conf` and applies it when possible.
* **Live root approval:** changing sysctls on a running system requires
  administrator approval (the package helper cannot bypass polkit/sudo). If
  forwarding is still `0` after upgrading, approve/run once as root:

```bash
sudo sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
# or, after the package persisted the file:
sudo sysctl -p /etc/sysctl.d/99-bahurupa-tailscale.conf
```

Verify with `sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding`,
`ip -4 addr show tailscale0`, `tailscale status` and `tailscale ping <peer>`.
MagicDNS lookups should keep working (`getent hosts <magicdns-name>` or
`tailscale dns status` on versions that provide it) instead of being captured
by Bahurupa's local DNS listener. Tailscale still depends on its own daemon,
authorization and control plane; Bahurupa only prevents its own filtering layers
from breaking the overlay.

## API & web UI

The loopback HTTP API is documented in [`docs/api.md`](docs/api.md) (v0.5). All `/api/*` routes except `/api/session` require `X-Auth-Token` or the `rethink_token` cookie. Bypass routes: `GET/POST /api/bypass`, `POST /api/bypass/probe`, `POST /api/bypass/activate`, `POST /api/bypass/disable`. Proxy rotation routes: `GET/POST /api/proxy/public-ip`, `POST /api/proxy/rotate`, `POST /api/proxy/rotation`, `POST /api/proxy/rotation/release` (release one/more cooldown entries and optionally switch now), `POST /api/proxy/profiles/refresh` (probe all saved profiles and return per-profile `public_ip` + `exit_ips` duplicate summary), `POST /api/proxy/profiles/dedupe` (keep one WARP profile per unique public IP and replace removed duplicates with credential-isolated Tor profiles), `GET/POST /api/proxy` profile `public_ip`/`ip_probe` fields; `POST /api/proxy` also validates `exempt_cidrs`. Blocklist routes return category descriptions and preset catalog (`GET /api/blocklists`), support `POST /api/blocklists/refresh?background=1`, and WireGuard routes include `POST /api/proxy/import-wireguard` and `POST /api/proxy/wireguard/helper` (auto-install). v0.4 added `GET /api/apps/usage`, `POST /api/firewall` (QUIC block + IP denylist), custom firewall rule routes `GET/POST /api/firewall/rules` and `PUT/POST/DELETE /api/firewall/rules/<id>` plus `POST /api/firewall/rules/<id>/toggle`, `POST/DELETE /api/dns/rewrite[/<domain>]`, `GET /api/service`, and `POST /api/service/autostart`. Static web UI assets are embedded in the daemon binary.

## Repository layout

```text
Cargo.toml                  Rust workspace (version 0.11.0)
crates/rethink-core/        library: config, activity, dns (wire/upstream/server),
                            blocklists, http_client (rustls), firewall, proxy, geo,
                            bypass, client, util
crates/rethinkd/            daemon binary + HTTP API + embedded web UI
crates/rethinkctl/          CLI binary
crates/rethink-app/         native eframe/egui GUI + headless --selftest
src/rethinkd/ui/            web UI assets embedded into rethinkd
docs/api.md                 HTTP API contract
docs/research-dns-bypass.md  research, sources, limitations
docs/dns-bypass-v2.md  deeper filtered-network bypass research + tunnel roadmap
docs/android-parity.md      Android feature-parity matrix and gap list
packaging/, systemd/        packager, smoke test, canonical desktop entries (io.github.kusal630.Bahurupa.desktop + rethinkd-web.desktop), unit file, Tor-default/opt-in-WARP rethink-warp-helper, rethink-wg-helper
src/, bin/, tests/          legacy Python implementation retained for reference
```

## Notes

* Root/CAP_NET_ADMIN is required for real `iptables`/`ip6tables` and binding port 53; without it the daemon still filters on high ports and reports firewall errors honestly.
* `rethink-app --selftest [N]` runs headless against a running daemon, prints `rethink-selftest: connected=... pages=... trunc=0 keys=... errors=0`, and exits without opening a window — used by `make smoke` and CI.
* Configure theme selection previews immediately and survives background status polls and in-flight snapshots until the daemon confirms the saved settings, so choosing “true black” (or any theme) no longer snaps back to dark before/while saving.
* Source-app attribution for allowed and blocked DNS queries and blocked proxy requests is computed locally from `/proc` socket inodes and, for desktop apps using `systemd-resolved`, its varlink AF_UNIX peers (`NETLINK_SOCK_DIAG`), stored only in the daemon's local private (`0600`) state files, and never uploaded; it is best-effort and shows “Unknown app” when the process cannot be determined (for example due to permissions or an ambiguous concurrent lookup).
* Local SOCKS5 endpoints such as Tor (`127.0.0.1:9050`) get a longer handshake budget (up to 12 s) for public-IP/profile probes instead of the 4 s remote-endpoint cap, so slow circuit setup no longer surfaces as a spurious “socks5 connect reply: timed out” error; genuinely unreachable or blocked exits still report the real transport error.
* Rotation through a local Tor exit automatically activates the Unrestricted Network profile first when it is not already effective (and reports the real activation error if that fails); background per-profile probing and the Proxy page warn “Tor exit needs Unrestricted Network active…” instead of silently reconfiguring the system or showing a misleading timeout.


### Tor profiles on filtered Wi-Fi (avoiding a Tor loop)

When a saved profile points at the local Tor SOCKS listener (`127.0.0.1:9050`), route Tor's own upstream connections through a local Cloudflare WARP MASQUE exit installed by `rethink-warp-helper`, e.g. add to `/etc/tor/torrc` and restart `tor`:

```
Socks5Proxy 127.0.0.1:18081
```

Without this, Tor's relay traffic follows the transparent proxy; while a WARP profile is active that works, but activating a Tor profile as the transparent upstream would loop Tor back into itself and cause intermittent `socks5 connect reply: timed out` errors. With `Socks5Proxy` set, Tor egress goes directly to the local WARP SOCKS port (loopback is exempt from the transparent redirect), so Tor profiles remain reliable even as the active transparent proxy. Rotation cooldown is capped at **2.5 hours** (one pool pass at the configured interval, capped at 150 minutes) and public-IP checks allow longer handshakes for loopback/Tor profiles.

## Privacy model — what Bahurupa does and does not hide

When protection and the transparent proxy are ON with Cloudflare DoH upstream:

- **DNS content is encrypted** between the daemon and Cloudflare (`https://cloudflare-dns.com/dns-query`). Your local Wi-Fi/filtered network cannot read DNS names or inject plain DNS answers; it sees TLS to Cloudflare's DoH endpoint (or WARP endpoints when the tunnel carries traffic).
- **Cloudflare WARP is optional and disclosed:** when you opt in (`--accept-tos`), traffic is encrypted in transit with TLS to Cloudflare's WARP service and decrypted there before reaching the Internet. Cloudflare can observe your source IP, destinations/DNS and traffic metadata and may log/retain it; Bahurupa does not claim Cloudflare cannot see or log it and does not present WARP as anonymity.
- **Most TCP web traffic is transparently proxied** through the selected WARP/Tor profile, so websites see the exit public IP (not your Wi-Fi public IP) and the local network sees encrypted tunnel traffic to the proxy/WARP endpoint. QUIC/UDP 443 is blocked while the proxy is active so browsers fall back to proxied TCP/TLS.
- **DNS blocklists and adult category** drop matching lookups and the proxy also rejects matching TLS SNI/HTTP Host names (including browser DoH endpoints when the requested site itself is blocklisted).
- **Not a complete anonymity guarantee.** Your Wi-Fi/ISP still sees that you connect to Cloudflare/WARP endpoints, traffic volumes/timing, and any non-proxied UDP or root-owned traffic. Cloudflare (DoH/WARP) and Tor exit nodes are trusted parties with their own logging/abuse policies; Tor exits see unencrypted HTTP and destination metadata. Root-owned daemon DNS lookups may go directly to Cloudflare DoH and reveal your real IP to Cloudflare DNS. WebRTC, non-443 UDP, IPv6 edge cases, browser fingerprints and logged-in accounts can still identify you. Bahurupa cannot defeat full TLS interception with a trusted CA or default-deny egress. Toggle protection ON and verify the active proxy/exit IP before relying on it; use Tor for stronger anonymity where it is reachable.

## Responsible use, legal and third-party notices

Bahurupa is a general-purpose privacy, DNS-filtering and proxy-management tool.
It is **not** intended for unauthorized access, attacking networks or devices,
evading lawful restrictions where you lack permission, or bypassing security
controls on networks you do not own. Only use its DNS, firewall, proxy and
encrypted-DNS features on devices you control and networks you own or are
authorized to use, and follow the acceptable-use policy, terms of service and
laws that apply to you. You are responsible for how you configure and use it.

* **No warranty.** The software is provided “as is”, without warranty of any
  kind, under the Apache License 2.0 (see [`LICENSE`](LICENSE)); always verify
  protection, DNS, firewall and proxy state before relying on it. Blocking or
  bypass failures, misconfiguration or third-party service changes are your
  responsibility to detect and correct.
* **No service-quota evasion.** Public-IP rotation and helper tooling are for
  network privacy, resilience on filtered networks and managing your own proxy
  exits. They must not be used to evade provider account quotas, free-tier
  limits, bans or access controls. In particular, account/free-limit quota
  errors are never bypassed by rotating the public IP.
* **External services and blocklists.** Optional presets and helper scripts
  fetch blocklists, DoH/DoT resolvers, Cloudflare WARP/`usque`, `wireproxy` or
  Tor resources directly from third parties. Those services, lists and binaries
  keep their own licenses, terms and privacy/abuse policies; Bahurupa does not
  bundle their content (except small built-in seed lists) and is not
  responsible for their availability or content. Review list sources and helper
  terms before enabling them.
* **Cloudflare WARP / Tor terms.** Bahurupa does not bundle the official
  Cloudflare WARP app or Tor binaries. The optional WARP helper downloads the
  third-party MIT-licensed `usque` client only when you run it, verifies its
  SHA-256, and requires `--accept-tos` before registration/install. WARP is
  opt-in and not anonymous: traffic is decrypted at Cloudflare, which can observe
  and log source IP, destinations/DNS and metadata under its own terms. Use of
  Cloudflare WARP/services remains subject to Cloudflare's applicable terms and
  policies (see the WARP client legal page and Cloudflare Application Terms of
  Service). Tor/SOCKS use is optional and remains subject to applicable law and
  Tor/network policies. You are responsible for confirming these terms allow
  your intended use.
* **Trademarks and affiliation.** Bahurupa is an independent project and is not
  affiliated with, endorsed by, or sponsored by Cloudflare, The Tor Project,
  WireGuard, Proton, Google, Quad9, AdGuard, or any other vendor or service
  named in the documentation; names are used only to identify compatibility
  targets or third-party services.
* **Third-party notices.** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
  for bundled/downloaded component notices and a Rust dependency license summary.
* **Privacy limits.** Encrypted DNS, WARP and Tor improve privacy but do not
  make you anonymous; read the [Privacy model](#privacy-model--what-bahurupa-does-and-does-not-hide).
  Never commit tokens, private keys, personal network identifiers or other
  secrets to the repository or public issue tracker.

## Contributors

- Project maintainer.
- **OpenCode** — AI coding agent contributing implementation, testing,
  documentation, packaging and release engineering.

Contributions are welcome via issues and pull requests. Keep changes focused,
run `cargo test --workspace` and `make smoke`, avoid new compiler warnings, and
respect the Apache-2.0 license and third-party licenses.
