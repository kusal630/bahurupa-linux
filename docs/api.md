# rethinkd HTTP API contract (v0.5)

Base URL: `http://127.0.0.1:8777` (configurable). All API routes are JSON.

## Auth

* Static assets are public: `GET /`, `/app.js`, `/style.css`, `/icon.svg`.
* Every `/api/*` route requires the daemon token:
  * header `X-Auth-Token: <token>`, **or**
  * cookie `rethink_token=<token>`.
* The UI reads the token from `?token=` in the URL once, stores it in
  `localStorage.rethink_token`, and sends it as `X-Auth-Token` on every call.
* Failed auth → `401` with `{"error":"unauthorized"}`.

Errors everywhere else: `{"error": "<message>"}` with 4xx/5xx.

## Endpoints

### GET /api/session
`{"authed": true|false, "version": "0.11.0"}` — no auth required; lets the UI decide
whether to show the token screen.

### GET /api/status
```json
{
  "authed": true, "version": "0.11.0", "uptime_s": 1234,
  "protected": true, "mode": "both",
  "privileged": false, "limited": true, "admin_available": false,
  "dry_run": true, "platform": "linux",
  "features": {"linux_firewall": false, "dns_hijack": false,
               "transparent_proxy": false, "encrypted_dns": true,
               "local_proxy": true},
  "running_as": "user (uid 1000)",
  "dns": {
    "enabled": true, "block_mode": "sinkhole",
    "listening": ["127.0.0.1:5300"], "listen": "127.0.0.1:5300",
    "redirect": "127.0.0.2:5300", "hijack": true,
    "upstream": "doh", "upstream_url": "https://dns.quad9.net/dns-query",
    "queries": 12345, "blocked": 678, "block_rate": 5.4,
    "last_hour": {"total": 100, "blocked": 7},
    "system_nameservers": ["1.1.1.1", "10.0.0.53"]
  },
  "firewall": {"enabled": true, "policy": "allow", "apps_blocked": 3, "dropped_packets": 1234,
               "block_quic": false, "ip_denylist": [],
               "error": null, "dry_run": false, "available": true},
  "proxy": {"enabled": false, "type": null, "endpoint": null, "active_conns": 0, "relayed": 0,
            "last_error": null},
  "bypass": {"enabled": false, "provider": "auto", "prefer": "doh", "last_selected": ""},
  "host": {"kernel": "6.x", "os": "Pop!_OS 26.04", "rust": "0.3.0", "uid": 1000}
}
```
`mode`: which modules run — `both` | `dns` | `firewall` (see `POST /api/mode`).
`privileged` means the daemon can apply firewall rules and bind port 53; `limited`
is its inverse. `admin_available` reports whether the current process has root or
the required capabilities, `dry_run` reports the `--dry-run` flag, and `features`
lists what is actually usable in this process. `dns.listen` is the first configured
resolver endpoint, `dns.listening` the endpoints that actually bound, and
`dns.redirect` the loopback address used by the port-53 hijack chain.

The Statistics page fetches `GET /api/stats/countries` only while it is open; the
GeoIP range table is loaded lazily to keep idle daemon RAM low.

### GET /api/stats
```json
{"series": [{"t": 1690000000, "total": 10, "blocked": 2}],
 "hourly": [{"t": 1689993600, "total": 40, "blocked": 7}],
 "top_blocked": [{"domain": "x.ads.com", "count": 12,
                  "apps": [{"app": "firefox", "count": 9},
                           {"app": "Unknown app", "count": 3}]}],
 "top_domains": [{"domain": "example.com", "count": 20, "allowed": 18, "blocked": 2,
                  "apps": [{"app": "firefox", "count": 15},
                           {"app": "sync-service", "count": 5}]}],
 "by_type": {"A": 40, "AAAA": 10, "HTTPS": 2}}
```
`series`: 60 one-minute buckets. `hourly`: 24 one-hour buckets (the heatmap).
`top_blocked[].apps` lists the originating applications for each blocked domain
(up to 5 per domain), based on best-effort `/proc` socket attribution on Linux;
blocked proxy SNI/Host rejects are included with the same attribution, and
unattributed blocks are grouped under `"Unknown app"`.
`top_domains` lists the most requested domains across both allowed and blocked
traffic with `allowed`/`blocked` counts and the same per-domain application
breakdown so clients can show which applications request which domains.

### GET /api/stats/countries
```json
{"state": "ready", "loading": false, "error": null, "updated_at": 1690000000,
 "source": "iptoasn.com", "seen": 152, "rows": 722144,
 "countries": [{"cc": "DE", "count": 41}],
 "asns": [{"asn": "AS15169", "name": "Google LLC", "count": 30}]}
```
Powers the Stats world map + contacted-provider rows.

* `POST /api/geo/refresh` `{"force":false}` → `{"ok":true,"started":true, …}` re-downloads the
  IP→ASN database (background thread; `state` goes `downloading` → `ready`).

* `POST /api/protected` `{"on":true}` → `{"ok":true,"protected":true}`
  (master switch behind the Home power button)

### GET /api/apps
```json
{"policy": "allow",
 "apps": [{"uid": 1000, "name": "Firefox", "exe": "/usr/bin/firefox",
           "processes": 12, "conns": 5, "action": "allow", "explicit": false,
           "running": true, "installed": true,
           "packets": 123, "dropped": 4, "blocked_queries": 7,
           "preset": "balanced",
           "bypass": {"dns": false, "firewall": false, "proxy": false, "hijack": false,
                      "all": false, "any": false},
           "recent_blocked": [{"t": 1690000000, "name": "ads.example.com", "uid": 1000}]}],
 "presets": [{"id": "balanced", "name": "Balanced privacy", "description": "…",
              "source": "Rethink-style curated rulesets + public lists", "domains": 40}]}
```
`policy`: `allow` = everything allowed except apps explicitly `block`ed;
`block` = everything blocked except apps explicitly `allow`ed.
`action`: the explicit rule (`allow`/`block`), or the policy default when none.
`explicit` marks a saved per-UID rule. `apps` lists both running processes/apps
(grouped by executable) and installed desktop applications discovered from system,
user, Flatpak and Snap `.desktop` entries, with `running`/`installed` flags; search
matches name, UID or executable. Firewall enforcement remains per UID: setting or
resetting an action applies to that application's UID (`firewall.apps`), including all
of its processes and installed entry.

* `POST /api/apps` `{"uid":1000,"action":"block"}` → updated `{"ok":true}`
* `POST /api/apps` or `POST /api/apps/config` with `{"uid":1000,"preset":"balanced"}`,
  `{"uid":1000,"bypass":{"dns":true}}` or `{"uid":1000,"bypass":{"all":true}}` → updated
  apps status. `preset: null` clears the per-app preset; bypass layers (`dns`,
  `firewall`, `proxy`, `hijack`) are updated atomically and preserved across partial
  layer changes. Unknown presets/layers → `400`. Bypassed apps are exempted from
  firewall policy/denylist/QUIC drops, DNS filtering (per-app preset + global
  blocklists), DNS port-53 hijack and transparent proxy redirection as selected.
* `DELETE /api/apps/<uid>` → remove the explicit rule, preset and bypass layers → `{"ok":true}`
* `POST /api/dns/unblock` `{"domain":"ads.example.com"}` → `{"ok":true,"action":"allow",…}`
  adds a global allow rule so the blocked query is immediately allowed for every app.
* `POST /api/policy` `{"policy":"block"}` → `{"ok":true}`
* `GET /api/apps` per-app objects also include `allowed_queries`, `blocked_queries`,
  `retained_blocked_queries`, `recent_queries` (up to 25 recent DNS queries with
  `name`, `type`, `blocked`, `reason`, `t` for that UID) and `recent_events` (recent
  DNS/proxy/firewall activity for that UID), powering the Applications page.
* `POST /api/apps/refresh` → `{"ok":true}` (rescan /proc for sockets/processes)

### GET /api/apps/usage
Per-app connection/process monitor sampled from `/proc` on a 5 s timer and kept in a
rolling 120-sample / ~10-minute ring persisted across restarts in a private `0600`
state file (`usage-state.json`). `app_count`/`total_conns` reflect active
running processes only.
```json
{"sample_interval_s": 5, "samples": [{"t": 1690000000, "app_count": 12,
  "total_conns": 41, "total_processes": 230, "apps": [...]}],
 "apps": [{"uid": 1000, "name": "firefox", "action": "allow", "conns": 5,
           "processes": 12, "packets": 123, "bytes": 45600}],
 "note": "Connections/processes sampled from /proc; packets/bytes are iptables counters for apps with explicit rules."}
```
`packets`/`bytes` come from the `RETHINK_APPS` iptables counters when available; the
socket/process counts show live sampled activity for all discovered applications.

Per-app privacy presets (`GET /api/apps` `presets`): `balanced`, `strict`,
`ads-trackers`, `malware`, `telemetry`, `social`, `adult`, `gambling`, `crypto`.
Preset domains/categories are curated from Rethink-style categories and public
blocklists (StevenBlack, AdGuard, HaGeZi, Spam404, Phishing Army); provenance is
reported in `source`.

### Custom firewall rules
* `GET /api/firewall/rules` → `{"rules":[…],"count":N,"dry_run":bool}` where each rule
  includes its config (`id`, `name`, `enabled`, `action: block|allow`, `app_uids`,
  `domains`, `ips`, `ports`, `protocol`, `note`) plus attribution counters (`blocked`,
  `blocked_queries`, `recent_blocked`, kernel packet/byte `packets`/`bytes`).
* `POST /api/firewall/rules` creates a rule; `PUT`/`POST /api/firewall/rules/<id>`
  updates it; `POST /api/firewall/rules/<id>/toggle` `{"enabled":true|false}`;
  `DELETE /api/firewall/rules/<id>` removes it. Every mutation returns the updated
  rules status. Validation errors → `400`, unknown id → `404`. Rules with network
  criteria emit `RETHINK_APPS` iptables/ip6tables rules commented `rethink-rule:<id>`;
  domain rules are enforced in DNS and the transparent proxy, and blocked items are
  attributed to the rule id. Global allow rules / `POST /api/dns/unblock` grant a
  domain higher privilege over block rules and blocklists.

### Advanced firewall filters
* `POST /api/firewall` accepts `block_quic` (boolean — drop outbound UDP/443 so browsers
  fall back to TCP through the transparent proxy) and/or `ip_denylist` (array or
  newline/comma-separated string of IPv4/IPv6 addresses or CIDRs, max 512; family
  separated into iptables/ip6tables drops before app policy). Returns the updated
  apps status (`policy`, `apps`, `block_quic`, `ip_denylist`, counters). An empty body,
  unknown types, or any invalid CIDR → `400` without saving.

### Service / login autostart
* `GET /api/service` → `{"root":{"installed","enabled","active","unit"},
  "user":{"autostart","unit_path","desktop_path"},"platform"}` — read-only status of the
  root systemd service and per-user login autostart.
* `POST /api/service/autostart` `{"target":"root"|"user","enabled":true|false}` →
  service status plus `ok`/`message`. `target:"root"` is only accepted from a
  privileged (root) daemon; `target:"user"` updates per-user systemd/XDG autostart.
  Invalid target/body → `400`. Turning root boot autostart off does not stop the
  currently running daemon; it only controls future boots.
* The native app's one-time administrator decision is stored per user in
  `$XDG_CONFIG_HOME/rethinkd/ui-state.json` (`root_prompt`: `granted`|`declined`).
  Once recorded, the app never prompts automatically at login again; explicit
  Configure actions (`rethinkd --install-system --enable`,
  `rethinkd --service-autostart on|off`) can still request admin permission.

### GET /api/blocklists
```json
{"categories": [{"id":"ads","name":"Ads","description":"Ad networks and advertising domains …",
                 "enabled":true,
                 "source":"https://raw.githubusercontent.com/…/hosts",
                 "domains":12345,"last_error":null,"builtin":true}],
 "custom": [{"id":"c1","name":"HaGeZi PRO mini","url":"https://…","enabled":true,
             "domains":200,"last_error":null}],
 "presets": [{"id":"hagezi-pro-mini","name":"HaGeZi PRO mini",
              "description":"Ads, trackers, telemetry, malware, phishing and scam domains …",
              "url":"https://…","added":true,"custom_id":"c1","enabled":true,
              "domains":200,"downloaded":true}],
 "totals": {"domains": 50000, "enabled": 4}}
```
`presets` is the catalog of selectable preset URL lists (HaGeZi PRO mini, HaGeZi Threat
Intelligence mini, Phishing Army, HaGeZi NSFW/Social/Gambling mini, OISD Big,
StevenBlack Fake News). `added`/`custom_id` let the UI show one-click Add or toggle/remove
state; adding the same URL again reuses the existing custom list. Custom URL parsing
auto-detects hosts, plain domain, dnsmasq, wildcard and Adblock formats. At daemon start
missing built-in categories and custom lists are fetched in the background; enabling an
empty category also triggers a background fetch, so category counts populate without a
manual refresh. `POST /api/blocklists/refresh` refreshes all categories/custom lists
synchronously.

* `POST /api/blocklists` `{"id":"ads","enabled":false}` → `{"ok":true}`
* `POST /api/blocklists/custom` `{"url":"https://…","enabled":true}` →
  `{"ok":true,"id":"c1"}` (synchronous initial fetch; duplicate URL returns existing id)
* `DELETE /api/blocklists/custom/<id>` → `{"ok":true}`
* `POST /api/blocklists/refresh` → `{"ok":true,"categories":n,"custom":n,"domains":n}`;
  `POST /api/blocklists/refresh?background=1` starts the refresh on a daemon thread and
  returns `{"ok":true,"started":true}` immediately.
* `POST /api/blocklists/test` `{"domain":"ads.example.com"}` →
  `{"blocked":true,"reason":"category:ads"}` (reason may be
  `builtin`, `custom:<url>`, `domain:block`, or `null` when allowed / overridden)

### GET /api/dns
```json
{"upstream": {"type":"doh","url":"https://dns.quad9.net/dns-query"},
 "enabled": true, "block_mode": "sinkhole",
 "hijack": true, "listen": "127.0.0.42:53",
 "queries": 12345, "blocked": 678,
 "log": [{"t":1690000000,"name":"example.com","type":"A","blocked":false,
          "reason":null,"client":"127.0.0.1","app":null,"uid":null}],
 "blocked_log": [{"t":1690000000,"name":"ads.example.com","type":"A","blocked":true,
                  "reason":"domain:block","client":"127.0.0.1",
                  "app":"firefox","uid":1000}],
 "allow": [], "block": ["bad.example.com", "*.ads.example", "re:^track\\d+\\."],
 "rewrites": {"printer.lan": "192.168.1.20", "*.home.test": "fd00::10"}}
```

Per-domain rule syntax (`domains.block`/`domains.allow`):
* `example.com` — exact domain plus suffix walk-up matching.
* `*.example.com` — wildcard subdomains only (`x.example.com`, not `example.com`).
* `re:<pattern>` — regular expression matched case-insensitively against the queried
  domain (`regex-lite` syntax; invalid regex → `400`).

Allow rules take priority over block rules. `rewrites` maps a domain (exact or
`*.domain`) to a fixed IPv4/IPv6 address. Rewrites are answered locally before block
rules and upstream resolution and return A/AAAA records matching the target family
(or clean NODATA for the other family).

* `POST /api/dns/upstream` `{"type":"system"|"doh"|"dot"|"plain","url":"…"}` → `{"ok":true}`
  (`system` ignores `url`; `plain` takes comma-separated IPs; `doh` requires `https://…`;
  `dot` requires `tls://host[:port]`)
* `POST /api/dns/domain` `{"domain":"example.com|*.example.com|re:^pattern","action":"block"|"allow"}`
  → `{"ok":true}` (wildcard/regex validation errors → `400`)
* `DELETE /api/dns/domain/<domain>` → `{"ok":true}`
* `POST /api/dns/rewrite` `{"domain":"printer.lan|*.home.test","target":"192.168.1.20"|"fd00::10"}`
  → `{"ok":true}` (invalid domain or IP target → `400`)
* `DELETE /api/dns/rewrite/<domain>` → `{"ok":true}` (missing → `400`)
* `POST /api/dns/hijack` `{"enabled":true}` → `{"ok":true}`
* `POST /api/dns/blockmode` `{"mode":"sinkhole"|"nxdomain"|"servfail"|"refused"}` →
  `{"ok":true,"block_mode":"nxdomain"}` — the reply sent for every blocked domain
  (`sinkhole` answers 0.0.0.0, `nxdomain` NXDOMAIN, `servfail`/`refused` hide the block).
  Invalid mode → `400`.
* `POST /api/dns/clearlog` → `{"ok":true}` — clears the rolling `log` and retained
  `blocked_log` entries (daemon-wide counters and `top_blocked` are unchanged).

### Filtering mode
`POST /api/mode` `{"mode":"both"|"dns"|"firewall"}` → `{"ok":true,"mode":"both"}`

Selects which protection modules run: `dns` starts/stops the resolver, `firewall`
arms/disarms the per-app filter jump, and the port-53 hijack follows **dns enabled**.
Unknown mode → `400`. In `firewall` mode DNS queries are not intercepted or logged;
per-app firewall drops still appear as blocked activity events. A successful change
records a `system` event (“Filtering mode set to …”) in `/api/activity`.

### Config export / import
* `GET /api/config` → the full persisted configuration as JSON (the API token is
  **never** included). Safe to write to disk as a backup.
* `POST /api/config` `<partial config>` → `{"ok":true,"mode":"…"}`.
  Only known top-level keys (`protected`, `dns`, `blocklists`, `domains`,
  `firewall`, `proxy`, `bypass`, `settings` — `settings.listen` is ignored) are accepted;
  `firewall` includes `apps`, `app_presets` (UID → preset id) and `app_bypass`
  (UID → `{dns, firewall, proxy, hijack}`), preserving per-app rules across restarts;
  anything else or a wrong type → `400`. Applied live: blocklists reload, DNS
  lifecycle follows the imported `dns.enabled`, proxy/firewall are re-applied,
  and `dns.block_mode` is clamped to a known value.

### GET /api/proxy
```json
{"enabled": false, "type": "http", "host": "127.0.0.1", "port": 8080,
 "local_port": 0, "username": "", "password_set": false, "bypass_lan": true,
 "bypass_domains": ["*.local"],
 "exempt_cidrs": ["162.159.192.0/20", "188.114.96.0/22", "2606:4700:103::/48"],
 "active": 0, "relayed": 0, "last_error": null,
 "endpoint": null, "listening_port": 0,
 "profiles": [], "profile_count": 0,
 "profile_probe": {"busy": false, "last_at": 0},
 "exit_ips": {"profiles": 0, "checked": 0, "failed": 0, "unchecked": 0,
              "all_checked": false, "unique": 0, "duplicate_profiles": 0,
              "all_unique": false, "duplicate_groups": []},
 "last_test": null,
 "public_ip": {"ip": "", "via_proxy": false, "endpoint": "", "at": 0,
               "elapsed_ms": 0, "error": null},
 "rotation": {"enabled": false, "interval_secs": 300, "interval_minutes": 5,
              "busy": false, "last_at": 0, "next_at": 0, "last_index": -1,
              "last_profile": "", "last_ip": "", "last_error": ""}}
```
* `type`: `http` | `socks5` | `https` | `socks5s` (`https`/`socks5s` wrap the proxy
  handshake in TLS, useful on port 443). `local_port` 0 picks the default local
  transparent-proxy listener port (`18080`); it is the local iptables REDIRECT
  target and never reuses `port` (which is the upstream proxy port and commonly
  shares loopback with Tor/ss-local). Set it explicitly if 18080 is taken.
* `exempt_cidrs`: destination CIDRs that RETURN before the transparent REDIRECT
  (in addition to root's UID and LAN bypass). Defaults to Cloudflare WARP endpoint
  ranges (`162.159.192.0/20`, `188.114.96.0/22`, `2606:4700:103::/48`) so a local
  WARP/MASQUE/helper or VPN dialer does not loop back into our proxy. `POST /api/proxy`
  accepts a JSON array or comma-separated string; bare IPs normalize to `/32` or `/128`,
  and any invalid CIDR returns `400` without saving. IPv4 rules go to iptables and
  IPv6 rules to ip6tables. Local helpers dialing other public endpoints need custom
  entries here.
* `POST /api/proxy` same shape (`password` write-only, omitted when empty) → `{"ok":true}`
* `POST /api/proxy/toggle` `{"enabled":true}` → `{"ok":true}` (requires host+port set)
* `POST /api/proxy/import`, `POST /api/proxy/use`, `DELETE /api/proxy/profile/<index>`,
  `POST /api/proxy/test` manage and test saved proxy profiles (`http|socks5|https|socks5s`).
* Each saved profile in `GET /api/proxy` includes `key`, `public_ip` (last observed
  public exit IP, empty until checked) and `ip_probe` `{ip, ok, error, at, elapsed_ms,
  name, endpoint}`. `exit_ips` summarizes the pool: `profiles`, `checked`, `failed`,
  `unchecked`, `all_checked`, `unique` distinct public IPs, `duplicate_profiles`,
  `all_unique`, and `duplicate_groups` (`[{ip, count, profiles}]`) so shared/duplicate
  WARP exits are reported honestly instead of implying unique exits. `GET /api/proxy`
  itself does not probe; call `POST /api/proxy/profiles/refresh` (alias
  `POST /api/proxy/profiles/probe`) to start a bounded background probe of every saved
  profile in parallel batches. It returns immediately (`started`, `message`, plus
  `profile_probe.busy`); poll `GET /api/proxy` until `profile_probe.busy` is false.

### Public-IP check and rotation
* `GET /api/proxy/public-ip` or `POST /api/proxy/public-ip` with optional
  `{"direct":true}` (or `{"via_proxy":false}`) → proxy status plus `ok`, `message`,
  `error` on failure, and `public_ip` `{ip, via_proxy, endpoint, at, elapsed_ms, error}`.
  Uses the active proxy tunnel when enabled, otherwise a direct HTTPS IP-echo check.
  Public-IP detection rejects private/loopback/CGNAT/documentation ranges.
  After a daemon restart, if no live check has run yet, `public_ip` falls back to the
  last verified `rotation.last_ip` with `"cached": true` until the next check/rotation.
* `POST /api/proxy/rotation/release` → release a public IP and/or profile from the
  rotation cooldown history so it can be reused. Body accepts any selector:
  `{"ip":"203.0.113.10"}`, `{"profile_key":"socks5://127.0.0.1:1080|Example-Exit"}`,
  `{"profile":"WARP-07"}` (saved profile name or key), `{"index":6}` (saved profile
  index), or `{"all":true}` to clear every cooldown record. Multiple selectors are
  ANDed to target a specific record. Add `"use":true` to switch to the matching saved
  profile immediately and verify its public IP through the tunnel (same verification
  as rotation; `previous_ip`/`public_ip` updated); release-only returns the normal
  proxy status. Response is proxy status plus `ok`, `released` (number of history
  records removed), `message`, and for `use:true` `used_index`, `used_profile`,
  `public_ip` (plus `profile_index`/`profile_name` for release-only when matched).
  Empty selectors → `400`; an unmatched selector succeeds with `released:0`.
* `POST /api/proxy/rotate` → manually rotate to the next saved profile (round-robin),
  verifying the exit public IP through the proxy tunnel before applying. Rotation is
  strict: it must select a genuinely fresh public IP that differs from the current IP,
  was not used within the cooldown window, and whose profile is not in cooldown.
  Profiles in cooldown are still probed because a WARP tunnel's public IP can change,
  but a profile/IP still in cooldown is skipped. Failed endpoints (and sibling profiles
  sharing an endpoint that failed at transport level) are skipped. When every
  reachable exit is in cooldown, returns the same IP, or is unreachable, rotation fails
  honestly (`ok:false`, HTTP 200, error says no fresh public IP available); it never
  silently falls back to reusing a previous IP/profile. Response is proxy status plus
  `ok`, `message`, `error` (on failure), `reused` (always false), `attempts` (index,
  profile, endpoint, ok, ip, same_ip, cooldown, skipped, endpoint_failed, elapsed_ms,
  error), `previous_ip`, `new_ip`, `changed`, `profile`, `elapsed_ms`. Requires at
  least two saved profiles; use `POST /api/proxy/rotation/release` explicitly to make
  a cooled-down IP/profile available again.
* `POST /api/proxy/rotation` `{"enabled":true,"interval_secs":300}` or
  `{"enabled":true,"interval_minutes":5}` → update the timed rotation schedule.
  Interval must be 1 second–30 days; enabling requires at least two saved profiles and
  activates the proxy/protection (auto-selecting the first profile if none active).
  Returns proxy status plus `ok`, `message`; validation errors → `400`.
  The daemon checks the schedule once per second and runs the same verified rotation.
* Config `proxy.rotation` defaults:
  `{"enabled":false,"interval_secs":300,"last_at":0,"next_at":0,"last_index":-1,
  "last_profile":"","last_ip":"","last_error":""}`.
* Honest limitation: rotation needs at least two working exit proxies (and exit IPs
  that actually differ). It cannot defeat full TLS deep inspection, default-deny
  egress or ECH blocking.

### WireGuard import
* `POST /api/proxy/import-wireguard` (also `POST /api/proxy/wireguard`) with
  `{"text":"<WireGuard .conf>","filename":"ProtonVPN_US-NY#12.conf","name":"…",
  "country":"US","activate":false}` → proxy status plus `ok`, `imported`, `added`,
  `total`, `index`, `activated`, `activation_requested`, `message`, `profile` and
  optional `public_ip`/`error`. Accepts plain `[Interface]`/`[Peer]` WireGuard client
  configs (Proton VPN, Mullvad, IVPN, wg-quick). Private keys are stored only in a 0600
  file under `wireguard/` and never appear in JSON config, status, exports or CLI output.
  Activation is verified end-to-end through the loopback SOCKS5 tunnel; if WireGuard UDP
  is blocked, the profile is saved inactive and the current exit is preserved.
* `POST /api/proxy/wireguard/helper` ensures the pinned `wireproxy` helper is installed
  (returns proxy status + `ok`/`message`). The `.deb` bundles
  `/usr/lib/rethinkd/wireproxy`; as a fallback the root daemon can run the packaged
  `rethink-wg-helper install` automatically when importing/activating a profile, so no
  terminal step is required from the user.
* `GET /api/proxy` includes `wireguard: {helper, available, running, dir}`.
* `POST /api/proxy/profiles/dedupe` `{"probe_missing":true|false,"replace_with_tor":true|false}`
  probes profiles, keeps one WARP profile per unique public IP, removes duplicate WARP
  profiles and (unless disabled) appends the same number of credential-isolated Tor
  SOCKS5 profiles (`Tor-NN` / `torNN` / `isolate` on `127.0.0.1:9050`). Returns proxy
  status plus `removed`, `added`, `probed`, `active_removed` and `message`.

### GET /api/settings
```json
{"theme":"dark","start_protected":true,"log_level":"info",
 "listen":"127.0.0.1:8777","token_hint":"a1b2c3d4",
 "version":"0.11.0","uptime_s":120,"dry_run":false}
```
* `POST /api/settings` → `{"ok":true}`

Blocklist enforcement beyond DNS: while the transparent proxy is enabled, the daemon
drops QUIC (UDP/443) so browsers fall back to TCP through the proxy and checks the
TLS SNI / HTTP Host against the same enabled DNS blocklists (including `adult`).
Blocked connections are recorded as `proxy` `blocked` activity events and appear in
`blocked_events`.

DNS query logs, blocked logs, activity events, statistics and app-usage samples are
persisted across daemon restarts and package updates in private `0600` files under
`/var/lib/rethinkd` for the system config, or the config directory for unprivileged
configs (`activity-state.json`, `usage-state.json`). Configuration is written atomically with
a validity-checked `config.json.bak` backup; a corrupt or missing main config recovers
the last valid settings/rules from the backup (corrupt files are kept as
`config.json.corrupt-<stamp>`). The Logs page offers inline
**Block domain** actions for DNS/proxy rows (calling `POST /api/dns/domain`) and Home's
**All logs** opens Logs scoped to that single query.

### GET /api/activity?limit=200
```json
{"events":[{"t":1690000000,"kind":"dns","name":"ads.x.com","action":"blocked",
            "reason":"category:ads","uid":null,"app":null}],
 "blocked_events":[{"t":1690000000,"kind":"dns","name":"ads.x.com","action":"blocked",
                    "reason":"category:ads","uid":null,"app":null}]}
```
`kind`: `dns` | `firewall` | `proxy` | `system`. `app`/`uid` are best-effort source
attribution (resolved via `/proc` socket inodes for blocked DNS queries and blocked
proxy TLS SNI/HTTP Host requests on Linux; `null` on other platforms, when
permissions deny lookup, or when the source is ambiguous). `blocked_events` is a
retained ring (newest first) of blocked DNS, proxy and firewall events so blocks
remain discoverable even after many allowed queries or proxy relays fill `events`.

### Encrypted DNS / filtered-network bypass (Unrestricted Network)
* `GET /api/bypass` →
  `{"config": {…BypassConfig…}, "active": false, "configured": false,
  "probed_this_session": false, "dns_listening": true,
  "hijack_active": true, "dns_upstream": {"type":"system","url":""},
  "dns_hijack": true, "protected": true, "providers": [{"id":"cloudflare","name":"…","doh":"…","dot":"…"}],
  "probes": [], "selected": null, "elapsed_ms": 0, "last_probe_at": 0,
  "techniques": [{"id":"doh","description":"…","implemented":true}],
  "limitations": ["…"]}`. `active` is true only when the bypass flag is enabled,
  protection and the DNS module are enabled, the DNS listener is running,
  `config.last_selected` equals the live `dns.upstream` (`kind:url`), and — if this
  daemon session ran a probe — that probe selected a working resolver. `configured`
  reports the raw saved flag; `hijack_active` reports whether the port-53 hijack is
  currently effective. `probed_this_session` is false after a daemon restart until a
  probe runs, so clients can distinguish a configured-but-unverified resolver from a
  verified probe result (an empty `probes` list means "not probed yet", not "0
  reachable resolvers").
* `POST /api/bypass` accepts any of `prefer` (`doh|dot|plain|system`),
  `provider` (`auto|cloudflare|google|quad9|adguard|custom`), `custom_doh` (`https://…`),
  `custom_dot` (`tls://host[:port]`), `auto_select`, `probe_on_start`, `enabled`
  → updated bypass status. Invalid values → `400`. `enabled: true` runs the same
  probe/apply activation flow as `/api/bypass/activate` (it never merely flips the
  flag); `enabled: false` runs `/api/bypass/disable`.
* `POST /api/bypass/probe` `{"full":false,"apply":false}` → bypass status plus
  `ok`, `probes` (kind/provider/url/ok/latency_ms/error), `selected`,
  `elapsed_ms`, `applied` (and `apply_error` if applying failed). Probes run inline
  (timeout ~6s per endpoint); `full` tests every candidate, not just until the first success.
* `POST /api/bypass/activate` → probes if no working selection is cached, applies the
  selected DoH/DoT/plain endpoint to `dns.upstream`, sets `bypass.enabled`,
  `last_selected`, `dns.enabled=true`, `dns.hijack=true`, `protected=true`,
  restarts DNS and re-applies firewall. Returns bypass status; `400` if nothing works.
* `POST /api/bypass/disable` → sets `bypass.enabled=false` and returns bypass status.

Config `bypass` defaults:
`{"enabled":false,"auto_select":true,"prefer":"doh","provider":"auto","custom_doh":"",
"custom_dot":"","probe_on_start":false,"last_selected":"","last_probe_at":0}`.

## Conventions

* All timestamps are unix epoch **seconds** (int).
* Numbers are ints unless noted.
* Every POST answers `{"ok":true}` plus any echoed field, unless it returns a resource.
* No CDN assets, no external requests from the UI.
