#!/usr/bin/env bash
# Build the Rust release binaries, the .deb, the source tarball and SHA256SUMS.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(tr -d '[:space:]' < VERSION)"
ARCH=amd64
PKG=rethinkd
OUT=dist
STAGE="$OUT/stage"

command -v dpkg-deb >/dev/null || { echo "dpkg-deb is required" >&2; exit 1; }
command -v cargo >/dev/null || { echo "cargo is required to build the Rust binaries" >&2; exit 1; }

CARGO_VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
[ "$CARGO_VERSION" = "$VERSION" ] || { echo "version mismatch: VERSION=$VERSION Cargo.toml=$CARGO_VERSION" >&2; exit 1; }

cargo build --release -p rethinkd -p rethinkctl -p rethink-app

rm -rf "$OUT/stage" "$OUT/rethinkd_${VERSION}_${ARCH}.deb"
mkdir -p \
  "$STAGE/usr/bin" \
  "$STAGE/usr/lib/systemd/system" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/metainfo" \
  "$STAGE/usr/share/icons/hicolor/scalable/apps" \
  "$STAGE/usr/share/doc/rethinkd" \
  "$STAGE/DEBIAN"

install -m 0755 target/release/rethinkd "$STAGE/usr/bin/rethinkd"
install -m 0755 target/release/rethinkctl "$STAGE/usr/bin/rethinkctl"
install -m 0755 target/release/rethink-app "$STAGE/usr/bin/rethink-app"
install -m 0755 packaging/rethink-root-ui "$STAGE/usr/bin/rethink-root-ui"

install -m 0644 systemd/rethinkd.service "$STAGE/usr/lib/systemd/system/rethinkd.service"
install -m 0644 packaging/io.github.kusal630.RethinkRoot.desktop "$STAGE/usr/share/applications/io.github.kusal630.RethinkRoot.desktop"
install -m 0644 packaging/rethinkd-web.desktop "$STAGE/usr/share/applications/rethinkd-web.desktop"
install -m 0644 packaging/io.github.kusal630.RethinkRoot.metainfo.xml "$STAGE/usr/share/metainfo/io.github.kusal630.RethinkRoot.metainfo.xml"
install -m 0644 packaging/icons/io.github.kusal630.RethinkRoot.svg "$STAGE/usr/share/icons/hicolor/scalable/apps/io.github.kusal630.RethinkRoot.svg"
install -m 0644 docs/api.md "$STAGE/usr/share/doc/rethinkd/api.md"
install -m 0644 docs/research-fortinet-bypass.md "$STAGE/usr/share/doc/rethinkd/research-fortinet-bypass.md"

SIZE=$(du -sk "$STAGE" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: libc6 (>= 2.34), libgcc-s1, iptables
Recommends: xdg-utils
Installed-Size: $SIZE
Maintainer: Rethink Root <rethink-root@users.noreply.github.com>
Homepage: https://github.com/kusal630/rethink-root-linux
Description: system-wide DNS firewall, per-app blocker and proxy for Linux
 Rethink Root runs at the root level of your machine: it filters DNS for the
 whole system, blocks selected apps from talking to the network, and can send
 outbound traffic through your own HTTP/SOCKS5 or TLS-wrapped proxy. A native
 Rust app ("Rethink Root" in your app grid), a local web UI and the rethinkctl
 command drive every feature, including encrypted-DNS bypass for restrictive
 Fortinet-style networks. The daemon is a small Rust binary with no Python
 runtime dependency.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
case "$1" in
  configure)
    if ! getent group rethinkd >/dev/null; then groupadd --system rethinkd; fi
    if ! getent passwd rethinkd >/dev/null; then
      useradd --system --gid rethinkd --home-dir /var/lib/rethinkd \
        --shell "$(command -v nologin || echo /usr/sbin/nologin)" rethinkd
    fi
    mkdir -p /etc/rethinkd /var/lib/rethinkd
    chown -R rethinkd:rethinkd /etc/rethinkd /var/lib/rethinkd
    chmod 0750 /etc/rethinkd
    # the installing user keeps read access to the API token via the group
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
      usermod -aG rethinkd "$SUDO_USER" || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl enable rethinkd.service >/dev/null 2>&1 || true
      systemctl restart rethinkd.service >/dev/null 2>&1 || true
    fi
    # the installing user gets a private copy of the API token so that the
    # desktop launcher and rethinkctl work before the next login (new group)
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && [ -f /etc/rethinkd/token ]; then
      UHOME=$(getent passwd "$SUDO_USER" | cut -d: -f6)
      if [ -n "$UHOME" ] && [ -d "$UHOME" ]; then
        install -d -m 0700 -o "$SUDO_USER" -g "$SUDO_USER" "$UHOME/.config/rethinkd"
        install -m 0600 -o "$SUDO_USER" -g "$SUDO_USER" /etc/rethinkd/token "$UHOME/.config/rethinkd/token"
      fi
    fi
    command -v update-desktop-database >/dev/null 2>&1 && \
      update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
    command -v update-mime-database >/dev/null 2>&1 && \
      update-mime-database /usr/share/mime >/dev/null 2>&1 || true
    command -v appstreamcli >/dev/null 2>&1 && \
      appstreamcli refresh --force >/dev/null 2>&1 || true
    ;;
esac
exit 0
EOF

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
case "$1" in
  remove|upgrade|deconfigure)
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop rethinkd.service >/dev/null 2>&1 || true
      systemctl disable rethinkd.service >/dev/null 2>&1 || true
    fi
    ;;
esac
exit 0
EOF

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = purge ]; then
  rm -rf /var/lib/rethinkd/cache
fi
exit 0
EOF

chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

dpkg-deb --build --root-owner-group "$STAGE" "$OUT/rethinkd_${VERSION}_${ARCH}.deb" >/dev/null

# source tarball for people who prefer to build from git
TARBALL="$OUT/rethinkd_${VERSION}_linux_${ARCH}.tar.gz"
tar -czf "$TARBALL" \
  --exclude='__pycache__' --exclude='*.pyc' --exclude='dist' --exclude='.git' \
  --exclude='.firecrawl' --exclude='target' \
  -C .. \
  "$(basename "$PWD")/LICENSE" \
  "$(basename "$PWD")/VERSION" \
  "$(basename "$PWD")/README.md" \
  "$(basename "$PWD")/Cargo.toml" \
  "$(basename "$PWD")/Cargo.lock" \
  "$(basename "$PWD")/crates" \
  "$(basename "$PWD")/src/rethinkd/ui" \
  "$(basename "$PWD")/docs" \
  "$(basename "$PWD")/packaging" \
  "$(basename "$PWD")/systemd" \
  "$(basename "$PWD")/Makefile"

dpkg-deb --info "$OUT/rethinkd_${VERSION}_${ARCH}.deb" | head -20
(cd "$OUT" && sha256sum "rethinkd_${VERSION}_${ARCH}.deb" "rethinkd_${VERSION}_linux_${ARCH}.tar.gz" > SHA256SUMS.txt)
echo
echo "built:"
cat "$OUT/SHA256SUMS.txt"
