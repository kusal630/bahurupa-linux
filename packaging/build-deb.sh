#!/usr/bin/env bash
# Build the Rust release binaries, the .deb, the source tarball and SHA256SUMS.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."

VERSION="$(tr -d '[:space:]' < VERSION)"
ARCH="${ARCH:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}"
PKG=rethinkd
OUT=dist
STAGE="$OUT/stage"

command -v dpkg-deb >/dev/null || { echo "dpkg-deb is required" >&2; exit 1; }
command -v cargo >/dev/null || { echo "cargo is required to build the Rust binaries" >&2; exit 1; }

CARGO_VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
[ "$CARGO_VERSION" = "$VERSION" ] || { echo "version mismatch: VERSION=$VERSION Cargo.toml=$CARGO_VERSION" >&2; exit 1; }

# Validate shipped desktop/AppStream metadata when the tools are available.
if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate \
    packaging/io.github.kusal630.Bahurupa.desktop \
    packaging/rethinkd-web.desktop
fi
if command -v appstreamcli >/dev/null 2>&1; then
  appstreamcli validate --no-net packaging/io.github.kusal630.Bahurupa.metainfo.xml
fi

cargo build --release --locked -p rethinkd -p rethinkctl -p rethink-app

# The binaries are built on the host toolchain; declare the highest glibc
# symbol version they actually import instead of guessing a lower baseline.
LIBC_DEP="libc6"
if command -v objdump >/dev/null 2>&1; then
  GLIBC_MIN="$(for bin in target/release/rethinkd target/release/rethinkctl target/release/rethink-app; do
      objdump -T "$bin" 2>/dev/null || true
    done | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -V | tail -n 1 || true)"
  if [ -n "$GLIBC_MIN" ]; then
    LIBC_DEP="libc6 (>= $GLIBC_MIN)"
  fi
fi

# Bundle the pinned MIT-licensed wireproxy helper so WireGuard/Proton VPN
# .conf imports work immediately after package installation (no runtime
# download or user terminal step). The daemon also auto-installs it on demand
# as a fallback for source/unprivileged installs.
WIREPROXY_VERSION="1.1.3"
WIREPROXY_URL="https://github.com/windtf/wireproxy/releases/download/v${WIREPROXY_VERSION}/wireproxy_linux_amd64.tar.gz"
WIREPROXY_SHA256="e88c1d090740373fc606c1bafd81d9a5eadc642cce5667616e20e9d7a444f51c"
WIREPROXY_CACHE="target/wireproxy-linux-amd64-v${WIREPROXY_VERSION}"
if [ "${SKIP_WIREPROXY:-0}" != "1" ] && [ "$ARCH" = "amd64" ]; then
  if [ ! -x "$WIREPROXY_CACHE" ]; then
    command -v curl >/dev/null || { echo "curl is required to fetch wireproxy" >&2; exit 1; }
    command -v sha256sum >/dev/null || { echo "sha256sum is required to verify wireproxy" >&2; exit 1; }
    command -v tar >/dev/null || { echo "tar is required to extract wireproxy" >&2; exit 1; }
    wp_tmp="$(mktemp -d)"
    trap 'rm -rf "$wp_tmp"' EXIT
    echo "Fetching wireproxy v${WIREPROXY_VERSION} for the .deb..."
    curl -fsSL --retry 3 --connect-timeout 15 -o "$wp_tmp/wireproxy.tar.gz" "$WIREPROXY_URL"
    actual="$(sha256sum "$wp_tmp/wireproxy.tar.gz" | awk '{print $1}')"
    if [ "$actual" != "$WIREPROXY_SHA256" ]; then
      echo "wireproxy SHA-256 mismatch: expected $WIREPROXY_SHA256 got $actual" >&2
      exit 1
    fi
    tar --no-same-owner -xzf "$wp_tmp/wireproxy.tar.gz" -C "$wp_tmp"
    [ -f "$wp_tmp/wireproxy" ] || { echo "wireproxy tarball missing binary" >&2; exit 1; }
    install -m 0755 "$wp_tmp/wireproxy" "$WIREPROXY_CACHE"
    rm -rf "$wp_tmp"
    trap - EXIT
  fi
fi

mkdir -p "$OUT"
rm -rf "$OUT/stage" "$OUT/bahurupa_${VERSION}_${ARCH}.deb"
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
install -m 0755 packaging/rethink-warp-helper "$STAGE/usr/bin/rethink-warp-helper"
install -m 0755 packaging/rethink-wg-helper "$STAGE/usr/bin/rethink-wg-helper"
if [ -x "$WIREPROXY_CACHE" ]; then
  install -d -m 0755 "$STAGE/usr/lib/rethinkd"
  install -m 0755 "$WIREPROXY_CACHE" "$STAGE/usr/lib/rethinkd/wireproxy"
fi

install -m 0644 systemd/rethinkd.service "$STAGE/usr/lib/systemd/system/rethinkd.service"
install -m 0644 packaging/io.github.kusal630.Bahurupa.desktop "$STAGE/usr/share/applications/io.github.kusal630.Bahurupa.desktop"
install -m 0644 packaging/rethinkd-web.desktop "$STAGE/usr/share/applications/rethinkd-web.desktop"
install -m 0644 packaging/io.github.kusal630.Bahurupa.metainfo.xml "$STAGE/usr/share/metainfo/io.github.kusal630.Bahurupa.metainfo.xml"
install -m 0644 packaging/icons/io.github.kusal630.Bahurupa.svg "$STAGE/usr/share/icons/hicolor/scalable/apps/io.github.kusal630.Bahurupa.svg"
install -m 0644 LICENSE "$STAGE/usr/share/doc/rethinkd/LICENSE"
install -m 0644 NOTICE "$STAGE/usr/share/doc/rethinkd/NOTICE"
install -m 0644 THIRD_PARTY_NOTICES.md "$STAGE/usr/share/doc/rethinkd/THIRD_PARTY_NOTICES.md"
install -m 0644 docs/api.md "$STAGE/usr/share/doc/rethinkd/api.md"
install -m 0644 docs/research-dns-bypass.md "$STAGE/usr/share/doc/rethinkd/research-dns-bypass.md"
install -m 0644 docs/dns-bypass-v2.md "$STAGE/usr/share/doc/rethinkd/dns-bypass-v2.md"

SIZE=$(du -sk "$STAGE" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: $LIBC_DEP, libgcc-s1, iptables
Recommends: xdg-utils
Installed-Size: $SIZE
Maintainer: Bahurupa <bahurupa@users.noreply.github.com>
Homepage: https://github.com/kusal630/bahurupa-linux
Description: system-wide DNS firewall, per-app blocker and proxy for Linux
 Bahurupa runs at the root level of your machine: it filters DNS for the
 whole system, blocks selected apps from talking to the network, and can send
 outbound traffic through your own HTTP/SOCKS5 or TLS-wrapped proxy. A native
 Rust app ("Bahurupa" in your app grid), a local web UI and the rethinkctl
 command drive every feature, including encrypted-DNS bypass for restrictive
 filtered networks. The daemon is a small Rust binary with no Python
 runtime dependency.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

detect_install_user() {
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    printf '%s\n' "$SUDO_USER"
    return 0
  fi
  if [ -n "${DOAS_USER:-}" ] && [ "$DOAS_USER" != "root" ]; then
    printf '%s\n' "$DOAS_USER"
    return 0
  fi
  if [ -n "${PKEXEC_UID:-}" ] && [ "$PKEXEC_UID" != "0" ]; then
    getent passwd "$PKEXEC_UID" 2>/dev/null | cut -d: -f1 || true
  fi
  return 0
}

cleanup_firewall() {
  if command -v rethinkd >/dev/null 2>&1; then
    rethinkd --cleanup --config /etc/rethinkd/config.json >/dev/null 2>&1 || true
  fi
  for bin in iptables ip6tables; do
    command -v "$bin" >/dev/null 2>&1 || continue
    for pair in filter:RETHINK_APPS nat:RETHINK_DNS nat:RETHINK_PROXY; do
      table="${pair%%:*}"
      chain="${pair#*:}"
      while "$bin" -w -t "$table" -C OUTPUT -m comment --comment rethink-root -j "$chain" >/dev/null 2>&1; do
        "$bin" -w -t "$table" -D OUTPUT -m comment --comment rethink-root -j "$chain" >/dev/null 2>&1 || break
      done
      "$bin" -w -t "$table" -F "$chain" >/dev/null 2>&1 || true
      "$bin" -w -t "$table" -X "$chain" >/dev/null 2>&1 || true
    done
  done
}

case "$1" in
  configure)
    if ! getent group rethinkd >/dev/null; then
      groupadd --system rethinkd
    fi
    if ! getent passwd rethinkd >/dev/null; then
      useradd --system --gid rethinkd --home-dir /var/lib/rethinkd \
        --no-create-home --shell "$(command -v nologin || echo /usr/sbin/nologin)" rethinkd
    fi

    install -d -m 0750 -o root -g rethinkd /etc/rethinkd /var/lib/rethinkd /var/lib/rethinkd/cache
    chown -R root:rethinkd /etc/rethinkd /var/lib/rethinkd
    chmod 0750 /etc/rethinkd /var/lib/rethinkd /var/lib/rethinkd/cache

    if [ -f /etc/rethinkd/config.json ]; then
      chmod 0640 /etc/rethinkd/config.json
    fi
    if [ ! -s /etc/rethinkd/token ]; then
      umask 027
      TMPTOKEN=/etc/rethinkd/token.tmp
      ( head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$TMPTOKEN" )
      if [ ! -s "$TMPTOKEN" ]; then
        echo "rethinkd postinst: failed to generate API token" >&2
        rm -f "$TMPTOKEN"
        exit 1
      fi
      chown root:rethinkd "$TMPTOKEN"
      chmod 0640 "$TMPTOKEN"
      mv -f "$TMPTOKEN" /etc/rethinkd/token
    else
      chown root:rethinkd /etc/rethinkd/token
      chmod 0640 /etc/rethinkd/token
    fi

    INSTALL_USER="$(detect_install_user)"
    if [ -n "$INSTALL_USER" ] && id "$INSTALL_USER" >/dev/null 2>&1; then
      usermod -aG rethinkd "$INSTALL_USER" >/dev/null 2>&1 || true
    fi

    # Clear any stale redirects left by an older/crashed version before the
    # new daemon starts and reinstalls only working redirects.
    cleanup_firewall

    # Persist IPv4/IPv6 forwarding needed for Tailscale private networks
    # (subnet routers / exit nodes / routed LANs). Applied now when sysctl is
    # available; an already-running system can also apply it live with root:
    #   sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    if [ -d /etc/sysctl.d ]; then
      cat > /etc/sysctl.d/99-bahurupa-tailscale.conf <<'SYSCTL'
# Tailscale private-network forwarding for Bahurupa
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
SYSCTL
      if command -v sysctl >/dev/null 2>&1; then
        sysctl -q -p /etc/sysctl.d/99-bahurupa-tailscale.conf >/dev/null 2>&1 || true
      fi
    fi

    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl enable rethinkd.service >/dev/null 2>&1 || true
      systemctl restart rethinkd.service >/dev/null 2>&1 || true
    fi

    # Give the installing desktop user a private copy of the token so the app
    # and CLI work immediately, before the new rethinkd group applies at login.
    if [ -n "$INSTALL_USER" ] && id "$INSTALL_USER" >/dev/null 2>&1; then
      UHOME="$(getent passwd "$INSTALL_USER" | cut -d: -f6)"
      UGRP="$(id -gn "$INSTALL_USER" 2>/dev/null || echo "$INSTALL_USER")"
      if [ -n "$UHOME" ] && [ -d "$UHOME" ] && [ -f /etc/rethinkd/token ]; then
        mkdir -p "$UHOME/.config"
        install -d -m 0700 -o "$INSTALL_USER" -g "$UGRP" "$UHOME/.config/rethinkd"
        install -m 0600 -o "$INSTALL_USER" -g "$UGRP" /etc/rethinkd/token "$UHOME/.config/rethinkd/token"
      fi
    fi

    # Remove the legacy duplicate launcher installed by older packages; the
    # canonical entry is io.github.kusal630.Bahurupa.desktop.
    rm -f /usr/share/applications/rethinkd.desktop
    if command -v update-desktop-database >/dev/null 2>&1; then
      update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
      gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
    if command -v update-mime-database >/dev/null 2>&1; then
      update-mime-database /usr/share/mime >/dev/null 2>&1 || true
    fi
    if command -v appstreamcli >/dev/null 2>&1; then
      appstreamcli refresh --force >/dev/null 2>&1 || true
    fi
    ;;
esac
exit 0
EOF

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

cleanup_firewall() {
  if command -v rethinkd >/dev/null 2>&1; then
    rethinkd --cleanup --config /etc/rethinkd/config.json >/dev/null 2>&1 || true
  fi
  for bin in iptables ip6tables; do
    command -v "$bin" >/dev/null 2>&1 || continue
    for pair in filter:RETHINK_APPS nat:RETHINK_DNS nat:RETHINK_PROXY; do
      table="${pair%%:*}"
      chain="${pair#*:}"
      while "$bin" -w -t "$table" -C OUTPUT -m comment --comment rethink-root -j "$chain" >/dev/null 2>&1; do
        "$bin" -w -t "$table" -D OUTPUT -m comment --comment rethink-root -j "$chain" >/dev/null 2>&1 || break
      done
      "$bin" -w -t "$table" -F "$chain" >/dev/null 2>&1 || true
      "$bin" -w -t "$table" -X "$chain" >/dev/null 2>&1 || true
    done
  done
}

case "$1" in
  upgrade)
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop rethinkd.service >/dev/null 2>&1 || true
    fi
    cleanup_firewall
    ;;
  remove|deconfigure)
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop rethinkd.service >/dev/null 2>&1 || true
      systemctl disable rethinkd.service >/dev/null 2>&1 || true
    fi
    cleanup_firewall
    ;;
esac
exit 0
EOF

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

cleanup_firewall() {
  if command -v rethinkd >/dev/null 2>&1; then
    rethinkd --cleanup --config /etc/rethinkd/config.json >/dev/null 2>&1 || true
  fi
  for bin in iptables ip6tables; do
    command -v "$bin" >/dev/null 2>&1 || continue
    for pair in filter:RETHINK_APPS nat:RETHINK_DNS nat:RETHINK_PROXY; do
      table="${pair%%:*}"
      chain="${pair#*:}"
      while "$bin" -w -t "$table" -C OUTPUT -m comment --comment rethink-root -j "$chain" >/dev/null 2>&1; do
        "$bin" -w -t "$table" -D OUTPUT -m comment --comment rethink-root -j "$chain" >/dev/null 2>&1 || break
      done
      "$bin" -w -t "$table" -F "$chain" >/dev/null 2>&1 || true
      "$bin" -w -t "$table" -X "$chain" >/dev/null 2>&1 || true
    done
  done
}

case "$1" in
  remove|purge)
    cleanup_firewall
    rm -f /usr/share/applications/rethinkd.desktop
    if command -v update-desktop-database >/dev/null 2>&1; then
      update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
      gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
    if command -v appstreamcli >/dev/null 2>&1; then
      appstreamcli refresh --force >/dev/null 2>&1 || true
    fi
    ;;
esac
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = purge ]; then
  rm -rf /var/lib/rethinkd /etc/rethinkd
  rm -f /etc/sysctl.d/99-bahurupa-tailscale.conf
fi
exit 0
EOF

chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

dpkg-deb --build --root-owner-group "$STAGE" "$OUT/bahurupa_${VERSION}_${ARCH}.deb" >/dev/null

# Defense in depth: the shipping package is all-Rust, no Python payload.
if dpkg-deb -c "$OUT/bahurupa_${VERSION}_${ARCH}.deb" | grep -Eq '\.py[cod]?$|/usr/lib/python'; then
  echo "error: .deb unexpectedly contains Python files" >&2
  exit 1
fi

# source tarball for people who prefer to build from git
TARBALL="$OUT/bahurupa_${VERSION}_linux_${ARCH}.tar.gz"
tar -czf "$TARBALL" \
  --exclude='__pycache__' --exclude='*.pyc' --exclude='dist' --exclude='.git' \
  --exclude='.firecrawl' --exclude='target' \
  -C .. \
  "$(basename "$PWD")/LICENSE" \
  "$(basename "$PWD")/NOTICE" \
  "$(basename "$PWD")/THIRD_PARTY_NOTICES.md" \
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

dpkg-deb --info "$OUT/bahurupa_${VERSION}_${ARCH}.deb" || true
(cd "$OUT" && sha256sum "bahurupa_${VERSION}_${ARCH}.deb" "bahurupa_${VERSION}_linux_${ARCH}.tar.gz" > SHA256SUMS.txt)
echo
echo "built:"
cat "$OUT/SHA256SUMS.txt"
