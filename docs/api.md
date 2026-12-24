# rethinkd HTTP API contract (v0.3)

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
`{"authed": true|false, "version": "0.3.0"}` — no auth required; lets the UI decide
whether to show the token screen.

### GET /api/status
```json
{
  "authed": true, "version": "0.3.0", "uptime_s": 1234,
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
 "top_blocked": [{"domain": "x.ads.com", "count": 12}],
 "by_type": {"A": 40, "AAAA": 10, "HTTPS": 2}}
```
`series`: 60 one-minute buckets. `hourly`: 24 one-hour buckets (the heatmap).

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
 "apps": [{"uid": 1000, "name": "kusal", "exe": "/usr/bin/firefox",
           "processes": 12, "conns": 5, "action": "allow",
           "packets": 123, "dropped": 4}]}
```
`policy`: `allow` = everything allowed except apps explicitly `block`ed;
`block` = everything blocked except apps explicitly `allow`ed.
`action`: the explicit rule (`allow`/`block`), or the policy default when none.

* `POST /api/apps` `{"uid":1000,"action":"block"}` → updated `{"ok":true}`
* `DELETE /api/apps/<uid>` → remove the explicit rule → `{"ok":true}`
* `POST /api/policy` `{"policy":"block"}` → `{"ok":true}`
* `POST /api/apps/refresh` → `{"ok":true}` (rescan /proc for sockets/processes)

### GET /api/blocklists
```json
{"categories": [{"id":"ads","name":"Ads & tracking","enabled":true,
                 "source":"https://raw.githubusercontent.com/…/hosts",
                 "domains":12345,"last_error":null}],
 "custom": [{"id":"c1","url":"https://…","enabled":true,"domains":200,"last_error":null}],
 "totals": {"domains": 50000, "enabled": 4}}
```

* `POST /api/blocklists` `{"id":"ads","enabled":false}` → `{"ok":true}`
* `POST /api/blocklists/custom` `{"url":"https://…","enabled":true}` → `{"ok":true}`
* `DELETE /api/blocklists/custom/<id>` → `{"ok":true}`
* `POST /api/blocklists/refresh` → `{"ok":true,"categories":n,"domains":n}`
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
          "reason":null,"client":"127.0.0.1"}],
 "allow": [], "block": ["bad.example.com"]}
```

* `POST /api/dns/upstream` `{"type":"system"|"doh"|"dot"|"plain","url":"…"}` → `{"ok":true}`
  (`system` ignores `url`; `plain` takes comma-separated IPs; `doh` requires `https://…`;
  `dot` requires `tls://host[:port]`)
* `POST /api/dns/domain` `{"domain":"example.com","action":"block"|"allow"}` → `{"ok":true}`
* `DELETE /api/dns/domain/<domain>` → `{"ok":true}`
* `POST /api/dns/hijack` `{"enabled":true}` → `{"ok":true}`
* `POST /api/dns/blockmode` `{"mode":"sinkhole"|"nxdomain"|"servfail"|"refused"}` →
  `{"ok":true,"block_mode":"nxdomain"}` — the reply sent for every blocked domain
  (`sinkhole` answers 0.0.0.0, `nxdomain` NXDOMAIN, `servfail`/`refused` hide the block).
  Invalid mode → `400`.
* `POST /api/dns/clearlog` → `{"ok":true}`

### Filtering mode
`POST /api/mode` `{"mode":"both"|"dns"|"firewall"}` → `{"ok":true,"mode":"both"}`

Selects which protection modules run: `dns` starts/stops the resolver, `firewall`
arms/disarms the per-app filter jump, and the port-53 hijack follows **dns enabled**.
Unknown mode → `400`.

### Config export / import
* `GET /api/config` → the full persisted configuration as JSON (the API token is
  **never** included). Safe to write to disk as a backup.
* `POST /api/config` `<partial config>` → `{"ok":true,"mode":"…"}`.
  Only known top-level keys (`protected`, `dns`, `blocklists`, `domains`,
  `firewall`, `proxy`, `bypass`, `settings` — `settings.listen` is ignored) are accepted;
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
 "profiles": [], "profile_count": 0, "last_test": null,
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

### Public-IP check and rotation
* `GET /api/proxy/public-ip` or `POST /api/proxy/public-ip` with optional
  `{"direct":true}` (or `{"via_proxy":false}`) → proxy status plus `ok`, `message`,
  `error` on failure, and `public_ip` `{ip, via_proxy, endpoint, at, elapsed_ms, error}`.
  Uses the active proxy tunnel when enabled, otherwise a direct HTTPS IP-echo check.
  Public-IP detection rejects private/loopback/CGNAT/documentation ranges.
  After a daemon restart, if no live check has run yet, `public_ip` falls back to the
  last verified `rotation.last_ip` with `"cached": true` until the next check/rotation.
* `POST /api/proxy/rotate` → manually rotate to the next saved profile (round-robin),
  verifying the exit public IP through the proxy tunnel before applying. Failed or
  same-IP candidates are skipped; the previous proxy is retained if all fail. Response
  is proxy status plus `ok`, `message`, `error` (on failure), `attempts` (index,
  profile, endpoint, ok, ip, same_ip, elapsed_ms, error), `previous_ip`, `new_ip`,
  `changed`, `profile`, `elapsed_ms`. Requires at least two saved profiles; action
  failures return HTTP 200 with `ok:false` and `error`.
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

### GET /api/settings
```json
{"theme":"dark","start_protected":true,"log_level":"info",
 "listen":"127.0.0.1:8777","token_hint":"a1b2c3d4",
 "version":"0.3.0","uptime_s":120,"dry_run":false}
```
* `POST /api/settings` → `{"ok":true}`

### GET /api/activity?limit=200
```json
{"events":[{"t":1690000000,"kind":"dns","name":"ads.x.com","action":"blocked",
            "reason":"category:ads","uid":null,"app":null}]}
```
`kind`: `dns` | `firewall` | `proxy`. `app` is a best-effort process name.

### Fortinet / filtered-network bypass
* `GET /api/bypass` →
  `{"config": {…BypassConfig…}, "active": false, "dns_upstream": {"type":"system","url":""},
  "dns_hijack": true, "protected": true, "providers": [{"id":"cloudflare","name":"…","doh":"…","dot":"…"}],
  "probes": [], "selected": null, "elapsed_ms": 0, "last_probe_at": 0,
  "techniques": [{"id":"doh","description":"…","implemented":true}],
  "limitations": ["…"]}`
* `POST /api/bypass` accepts any of `prefer` (`doh|dot|plain|system`),
  `provider` (`auto|cloudflare|google|quad9|adguard|custom`), `custom_doh` (`https://…`),
  `custom_dot` (`tls://host[:port]`), `auto_select`, `probe_on_start`, `enabled`
  → updated bypass status. Invalid values → `400`.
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
