#!/usr/bin/env bash
# Unprivileged smoke test: boots the Rust daemon (dry-run) and exercises the
# API, web UI, CLI and headless native-app selftest. No display is required.
set -euo pipefail
cd "$(dirname "$0")/.."

# Never let the caller's environment redirect the smoke test to a real root
# daemon on :8777; it always runs its own temp daemon on free high ports.
unset RETHINK_ADDR RETHINK_TOKEN || true

command -v curl >/dev/null 2>&1 || { echo "smoke: curl is required" >&2; exit 1; }
command -v ss >/dev/null 2>&1 || { echo "smoke: ss (iproute2) is required" >&2; exit 1; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/rethinkd-smoke.XXXXXX")"
chmod 700 "$TMP"
export RETHINK_CONFIG="$TMP/config.json"

# Always build debug binaries so stale target/ output cannot hide failures.
cargo build -p rethinkd -p rethinkctl -p rethink-app
BIN="$PWD/target/debug"
VERSION="$(tr -d '[:space:]' < VERSION)"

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
  echo "smoke: could not find a free port" >&2
  return 1
}
PORT="$(free_port)"
DNS_PORT="$(free_port)"
while [ "$DNS_PORT" = "$PORT" ]; do
  DNS_PORT="$(free_port)"
done
cat > "$TMP/config.json" <<EOF
{"settings": {"listen": "127.0.0.1:$PORT"}, "dns": {"listen": ["127.0.0.1:$DNS_PORT"]}}
EOF
export RETHINK_ADDR="127.0.0.1:$PORT"

"$BIN/rethinkd" --dry-run --config "$TMP/config.json" >"$TMP/log" 2>&1 &
PID=$!
cleanup() {
  if [ -n "${PID:-}" ] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

ready=0
for _ in $(seq 1 100); do
  if grep -q "http://127.0.0.1:$PORT" "$TMP/log" 2>/dev/null; then ready=1; break; fi
  if ! kill -0 "$PID" 2>/dev/null; then break; fi
  sleep 0.1
done
if [ "$ready" -ne 1 ]; then
  echo "smoke: daemon did not start" >&2
  cat "$TMP/log" >&2 || true
  exit 1
fi

for _ in $(seq 1 50); do
  [ -s "$TMP/token" ] && break
  sleep 0.1
done
TOKEN="$(cat "$TMP/token")"
auth=(-H "X-Auth-Token: $TOKEN")

fail() { echo "FAIL: $1" >&2; exit 1; }

"$BIN/rethinkd" --version 2>&1 | grep "$VERSION" >/dev/null || fail "rethinkd version"

curl -sf "http://127.0.0.1:$PORT/api/session" | grep '"authed":false' >/dev/null || fail "session"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/status")" = "401" ] || fail "auth"
curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/status" | grep '"protected":true' >/dev/null || fail "status"
curl -sf -o /dev/null "http://127.0.0.1:$PORT/" || fail "ui index"
curl -sf -o /dev/null "http://127.0.0.1:$PORT/app.js" || fail "ui js"
curl -sf -o /dev/null "http://127.0.0.1:$PORT/style.css" || fail "ui css"
curl -sf -X POST "${auth[@]}" -d '{"domain":"smoke.test","action":"block"}' \
  "http://127.0.0.1:$PORT/api/dns/domain" >/dev/null || fail "block domain"
curl -sf -X POST "${auth[@]}" -d '{"domain":"smoke.test"}' \
  "http://127.0.0.1:$PORT/api/blocklists/test" | grep '"blocked":true' >/dev/null || fail "matcher"
curl -sf -X POST "${auth[@]}" -d '{"on":false}' "http://127.0.0.1:$PORT/api/protected" >/dev/null || fail "off"
curl -sf -X POST "${auth[@]}" -d '{"on":true}' "http://127.0.0.1:$PORT/api/protected" >/dev/null || fail "on"
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" status | grep "protection : ON" >/dev/null || fail "rethinkctl"

# block-answer mode ----------------------------------------------------------
curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/dns" | grep '"block_mode":"sinkhole"' >/dev/null || fail "blockmode read"
curl -sf -X POST "${auth[@]}" -d '{"mode":"nxdomain"}' \
  "http://127.0.0.1:$PORT/api/dns/blockmode" | grep '"block_mode":"nxdomain"' >/dev/null || fail "blockmode set"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${auth[@]}" -d '{"mode":"explode"}' \
  "http://127.0.0.1:$PORT/api/dns/blockmode")" = "400" ] || fail "blockmode validate"
curl -sf -X POST "${auth[@]}" -d '{"mode":"sinkhole"}' \
  "http://127.0.0.1:$PORT/api/dns/blockmode" >/dev/null || fail "blockmode restore"

# filtering mode (dns|firewall|both) ----------------------------------------
curl -sf -X POST "${auth[@]}" -d '{"mode":"dns"}' \
  "http://127.0.0.1:$PORT/api/mode" | grep '"mode":"dns"' >/dev/null || fail "mode dns"
curl -sf -X POST "${auth[@]}" -d '{"mode":"firewall"}' \
  "http://127.0.0.1:$PORT/api/mode" | grep '"mode":"firewall"' >/dev/null || fail "mode firewall"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${auth[@]}" -d '{"mode":"sideways"}' \
  "http://127.0.0.1:$PORT/api/mode")" = "400" ] || fail "mode validate"
curl -sf -X POST "${auth[@]}" -d '{"mode":"both"}' \
  "http://127.0.0.1:$PORT/api/mode" | grep '"mode":"both"' >/dev/null || fail "mode both"

# config export / import -----------------------------------------------------
curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/config" | grep '"firewall"' >/dev/null || fail "config export"
if curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/config" | grep '"token"' >/dev/null; then
  fail "config export leaks the token"
fi
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${auth[@]}" -d '{"nope":1}' \
  "http://127.0.0.1:$PORT/api/config")" = "400" ] || fail "config validate"

# DNS bypass surface (no live probe in smoke: must work offline) --------
curl -sf "${auth[@]}" "http://127.0.0.1:$PORT/api/bypass" | grep '"techniques"' >/dev/null || fail "bypass status"
curl -sf -X POST "${auth[@]}" -d '{"prefer":"dot","provider":"quad9"}' \
  "http://127.0.0.1:$PORT/api/bypass" | grep '"provider":"quad9"' >/dev/null || fail "bypass update"
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" bypass | grep "bypass enabled" >/dev/null || fail "rethinkctl bypass"
curl -sf -X POST "${auth[@]}" -d '{"prefer":"doh","provider":"auto"}' \
  "http://127.0.0.1:$PORT/api/bypass" >/dev/null || fail "bypass restore"

# extra rethinkctl checks ----------------------------------------------------
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" list | grep "total:" >/dev/null || fail "rethinkctl list"
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" test smoke.test | grep "BLOCKED" >/dev/null || fail "rethinkctl test"
RETHINK_CONFIG="$TMP/config.json" "$BIN/rethinkctl" app list | grep "policy:" >/dev/null || fail "rethinkctl apps"

# native Rust app selftest: headless, verifies API + every page's data, exits
APP_OUT="$(RETHINK_CONFIG="$TMP/config.json" "$BIN/rethink-app" --selftest 5 2>&1)" || { echo "$APP_OUT"; fail "rethink-app"; }
echo "$APP_OUT" | grep -q "connected=true" || { echo "$APP_OUT"; fail "rethink-app api"; }
echo "$APP_OUT" | grep -q "version=$VERSION" || { echo "$APP_OUT"; fail "rethink-app version"; }
echo "$APP_OUT" | grep -q "pages=about,applications,bypass,configure,dns,firewall,home,logs,proxy,stats" || { echo "$APP_OUT"; fail "rethink-app pages"; }
echo "$APP_OUT" | grep -q "trunc=0" || { echo "$APP_OUT"; fail "rethink-app truncated UI text"; }
echo "$APP_OUT" | grep -q "keys=true/false" || { echo "$APP_OUT"; fail "rethink-app keyboard shortcuts"; }
echo "$APP_OUT" | grep -q "errors=0" || { echo "$APP_OUT"; fail "rethink-app page data"; }
echo "native app selftest ok"

echo "smoke ok"
