#!/usr/bin/env bash
# Unprivileged smoke test: boots the Rust daemon (dry-run) and exercises the
# API, web UI, CLI and headless native-app selftest. No display is required.
set -euo pipefail
cd "$(dirname "$0")/.."

TMP="$(mktemp -d /tmp/opencode-rethinkd-smoke.XXXXXX 2>/dev/null || mktemp -d /tmp/rethinkd-smoke.XXXXXX)"
export RETHINK_CONFIG="$TMP/config.json"

# Build debug binaries on demand (matches `make test`).
if [ ! -x target/debug/rethinkd ] || [ ! -x target/debug/rethinkctl ] || [ ! -x target/debug/rethink-app ]; then
  cargo build -p rethinkd -p rethinkctl -p rethink-app
fi
BIN="$PWD/target/debug"

# Pick free TCP/UDP ports without needing Python.
busy_port() {
  local p="$1"
  { ss -ltnH 2>/dev/null; ss -lunH 2>/dev/null; } | awk '{print $4}' | grep -Eq "[:.]${p}$"
}
free_port() {
  local p
  for _ in $(seq 1 100); do
    p=$(( (RANDOM % 20000) + 30000 ))
    if ! busy_port "$p"; then echo "$p"; return 0; fi
  done
  echo "smoke: could not find a free port" >&2; exit 1
}
PORT="$(free_port)"
DNS_PORT="$(free_port)"
cat > "$TMP/config.json" <<EOF
{"settings": {"listen": "127.0.0.1:$PORT"}, "dns": {"listen": ["127.0.0.1:$DNS_PORT"]}}
EOF

"$BIN/rethinkd" --dry-run --config "$TMP/config.json" >"$TMP/log" 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true; sleep 0.3; rm -rf "$TMP"' EXIT
sleep 1.2

grep -q "http://127.0.0.1:$PORT" "$TMP/log" || { cat "$TMP/log"; exit 1; }
TOKEN="$(cat "$TMP/token")"
auth=(-H "X-Auth-Token: $TOKEN")

fail() { echo "FAIL: $1" >&2; exit 1; }

curl -sf "http://127.0.0.1:$PORT/api/session" | grep -q '"authed":false' || fail "session"
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PORT/api/status)" = "401" ] || fail "auth"
curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/status" | grep -q '"protected":true' || fail "status"
curl -sf -o /dev/null "http://127.0.0.1:$PORT/" || fail "ui index"
curl -sf -o /dev/null "http://127.0.0.1:$PORT/app.js" || fail "ui js"
curl -sf -o /dev/null "http://127.0.0.1:$PORT/style.css" || fail "ui css"
curl -sf -X POST "${auth[@]}" -d '{"domain":"smoke.test","action":"block"}' \
  "http://127.0.0.1:$PORT/api/dns/domain" >/dev/null || fail "block domain"
curl -sf -X POST "${auth[@]}" -d '{"domain":"smoke.test"}' \
  "http://127.0.0.1:$PORT/api/blocklists/test" | grep -q '"blocked":true' || fail "matcher"
curl -sf -X POST "${auth[@]}" -d '{"on":false}' "http://127.0.0.1:$PORT/api/protected" >/dev/null || fail "off"
curl -sf -X POST "${auth[@]}" -d '{"on":true}' "http://127.0.0.1:$PORT/api/protected" >/dev/null || fail "on"
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" status | grep -q "protection : ON" || fail "rethinkctl"

# block-answer mode ----------------------------------------------------------
curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/dns" | grep -q '"block_mode":"sinkhole"' || fail "blockmode read"
curl -sf -X POST "${auth[@]}" -d '{"mode":"nxdomain"}' \
  "http://127.0.0.1:$PORT/api/dns/blockmode" | grep -q '"block_mode":"nxdomain"' || fail "blockmode set"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${auth[@]}" -d '{"mode":"explode"}' \
  "http://127.0.0.1:$PORT/api/dns/blockmode")" = "400" ] || fail "blockmode validate"
curl -sf -X POST "${auth[@]}" -d '{"mode":"sinkhole"}' \
  "http://127.0.0.1:$PORT/api/dns/blockmode" >/dev/null || fail "blockmode restore"

# filtering mode (dns|firewall|both) ----------------------------------------
curl -sf -X POST "${auth[@]}" -d '{"mode":"dns"}' \
  "http://127.0.0.1:$PORT/api/mode" | grep -q '"mode":"dns"' || fail "mode dns"
curl -sf -X POST "${auth[@]}" -d '{"mode":"firewall"}' \
  "http://127.0.0.1:$PORT/api/mode" | grep -q '"mode":"firewall"' || fail "mode firewall"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${auth[@]}" -d '{"mode":"sideways"}' \
  "http://127.0.0.1:$PORT/api/mode")" = "400" ] || fail "mode validate"
curl -sf -X POST "${auth[@]}" -d '{"mode":"both"}' \
  "http://127.0.0.1:$PORT/api/mode" | grep -q '"mode":"both"' || fail "mode both"

# config export / import -----------------------------------------------------
curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/config" | grep -q '"firewall"' || fail "config export"
if curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/config" | grep -q '"token"'; then
  fail "config export leaks the token"
fi
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${auth[@]}" -d '{"nope":1}' \
  "http://127.0.0.1:$PORT/api/config")" = "400" ] || fail "config validate"

# Fortinet bypass surface (no live probe in smoke: must work offline) --------
curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/bypass" | grep -q '"techniques"' || fail "bypass status"
curl -sf -X POST "${auth[@]}" -d '{"prefer":"dot","provider":"quad9"}' \
  "http://127.0.0.1:$PORT/api/bypass" | grep -q '"provider":"quad9"' || fail "bypass update"
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" bypass | grep -q "bypass enabled" || fail "rethinkctl bypass"
curl -sf -X POST "${auth[@]}" -d '{"prefer":"doh","provider":"auto"}' \
  "http://127.0.0.1:$PORT/api/bypass" >/dev/null || fail "bypass restore"

# extra rethinkctl checks ----------------------------------------------------
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" list | grep -q "total:" || fail "rethinkctl list"
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" test smoke.test | grep -q "BLOCKED" || fail "rethinkctl test"
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" app list | grep -q "policy:" || fail "rethinkctl apps"

# native Rust app selftest: headless, verifies API + every page's data, exits
APP_OUT="$(RETHINK_CONFIG="$TMP/config.json" "$BIN/rethink-app" --selftest 5 2>&1)" || { echo "$APP_OUT"; fail "rethink-app"; }
echo "$APP_OUT" | grep -q "connected=true" || { echo "$APP_OUT"; fail "rethink-app api"; }
echo "$APP_OUT" | grep -q "version=0.2.0" || { echo "$APP_OUT"; fail "rethink-app version"; }
echo "$APP_OUT" | grep -q "pages=about,bypass,configure,dns,firewall,home,logs,proxy,stats" || { echo "$APP_OUT"; fail "rethink-app pages"; }
echo "$APP_OUT" | grep -q "trunc=0" || { echo "$APP_OUT"; fail "rethink-app truncated UI text"; }
echo "$APP_OUT" | grep -q "keys=true/false" || { echo "$APP_OUT"; fail "rethink-app keyboard shortcuts"; }
echo "$APP_OUT" | grep -q "errors=0" || { echo "$APP_OUT"; fail "rethink-app page data"; }
echo "native app selftest ok"

echo "smoke ok"
