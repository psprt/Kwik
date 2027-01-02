#!/usr/bin/env bash
set -euo pipefail

# Build OpenWrt .ipk (opkg) and .tar.gz bundles across all common router architectures.
# Usage: ./scripts/package-openwrt.sh <version> <dist_dir> [arch_filter]
# Compatible with OpenWrt 21.02 (e.g. GL.iNet Brume 3 / ARM64) through OpenWrt 24.x.

VERSION="${1:-1.0.0-beta.2}"
DIST_DIR="${2:-dist-openwrt}"
ARCH_FILTER="${3:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INIT_SRC="$REPO_ROOT/packaging/openwrt/kwik.init"
RAM_SRC="$REPO_ROOT/packaging/openwrt/kwik-ram.sh"
CONF_SRC="$REPO_ROOT/packaging/openwrt/config.jsonc"

mkdir -p "$DIST_DIR"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Format: <label>:<GOOS>:<GOARCH>:<GOARM>:<GOMIPS>
TARGETS=(
  "arm64:linux:arm64::"
  "armv7:linux:arm:7:"
  "amd64:linux:amd64::"
  "386:linux:386::"
  "mipsle-softfloat:linux:mipsle::softfloat"
  "mips-softfloat:linux:mips::softfloat"
  "riscv64:linux:riscv64::"
)

for entry in "${TARGETS[@]}"; do
  IFS=':' read -r label goos goarch goarm gomips <<< "$entry"
  if [ -n "$ARCH_FILTER" ] && [ "$label" != "$ARCH_FILTER" ]; then
    continue
  fi

  echo "==> Building OpenWrt target: $label ($goos/$goarch${goarm:+ GOARM=$goarm}${gomips:+ GOMIPS=$gomips})"
  stage="$WORK/$label"
  bin_out="$stage/data/usr/bin/kwik"
  mkdir -p "$stage/data/usr/bin" "$stage/data/etc/init.d" "$stage/data/etc/kwik" "$stage/control" "$stage/pkg"

  (
    cd "$REPO_ROOT"
    export GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0
    if [ -n "$goarm" ]; then export GOARM="$goarm"; else unset GOARM || true; fi
    if [ -n "$gomips" ]; then export GOMIPS="$gomips"; else unset GOMIPS || true; fi
    go build -trimpath -ldflags="-s -w" -o "$bin_out" ./cmd/kwik
  )
  chmod 0755 "$bin_out"
  cp "$RAM_SRC" "$stage/data/usr/bin/kwik-ram.sh"
  chmod 0755 "$stage/data/usr/bin/kwik-ram.sh"
  cp "$INIT_SRC" "$stage/data/etc/init.d/kwik"
  chmod 0755 "$stage/data/etc/init.d/kwik"
  cp "$CONF_SRC" "$stage/data/etc/kwik/config.jsonc"
  chmod 0644 "$stage/data/etc/kwik/config.jsonc"

  # 1. Portable tar.gz bundle with install.sh
  tarball_stage="$stage/tarball"
  mkdir -p "$tarball_stage/usr/bin" "$tarball_stage/etc/init.d" "$tarball_stage/etc/kwik"
  cp "$bin_out" "$tarball_stage/usr/bin/kwik"
  cp "$RAM_SRC" "$tarball_stage/usr/bin/kwik-ram.sh"
  chmod 0755 "$tarball_stage/usr/bin/kwik-ram.sh"
  cp "$INIT_SRC" "$tarball_stage/etc/init.d/kwik"
  cp "$CONF_SRC" "$tarball_stage/etc/kwik/config.jsonc"
  cat > "$tarball_stage/install.sh" <<'EOF'
#!/bin/sh
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
install -d /usr/bin /etc/init.d /etc/kwik
install -m 0755 "$DIR/usr/bin/kwik" /usr/bin/kwik
install -m 0755 "$DIR/usr/bin/kwik-ram.sh" /usr/bin/kwik-ram.sh
install -m 0755 "$DIR/etc/init.d/kwik" /etc/init.d/kwik
if [ ! -f /etc/kwik/config.jsonc ]; then
  install -m 0644 "$DIR/etc/kwik/config.jsonc" /etc/kwik/config.jsonc
else
  echo "Keeping existing /etc/kwik/config.jsonc"
fi
/etc/init.d/kwik enable || true
echo "Installed Kwik. Validate with: kwik check -c /etc/kwik/config.jsonc"
echo "Start service with: /etc/init.d/kwik start"
EOF
  chmod 0755 "$tarball_stage/install.sh"
  tar --owner=0 --group=0 -czf "$DIST_DIR/kwik-openwrt-${label}.tar.gz" -C "$tarball_stage" .

  # 2. OpenWrt opkg .ipk package (Architecture: all avoids sub-arch mismatch errors across cortex-a53/generic)
  installed_size="$(du -sk "$stage/data" | awk '{print $1}')"
  printf '2.0\n' > "$stage/pkg/debian-binary"
  cat > "$stage/control/control" <<EOF
Package: kwik
Version: ${VERSION}
Section: net
Priority: optional
Architecture: all
Installed-Size: ${installed_size}
Maintainer: psprt
License: MIT
Description: Kwik pure-Go programmable network workbench, observability gateway, AI egress sandbox, and KTP/1 kernel (binary arch: ${label})
EOF
  printf '/etc/kwik/config.jsonc\n' > "$stage/control/conffiles"
  cat > "$stage/control/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
chmod 0755 /usr/bin/kwik /usr/bin/kwik-ram.sh /etc/init.d/kwik 2>/dev/null || true
/etc/init.d/kwik enable >/dev/null 2>&1 || true
echo "Kwik installed. Edit /etc/kwik/config.jsonc, then run: /etc/init.d/kwik start"
exit 0
EOF
  cat > "$stage/control/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
/etc/init.d/kwik stop >/dev/null 2>&1 || true
/etc/init.d/kwik disable >/dev/null 2>&1 || true
exit 0
EOF
  chmod 0755 "$stage/control/postinst" "$stage/control/prerm"

  tar --owner=0 --group=0 -czf "$stage/pkg/control.tar.gz" -C "$stage/control" ./control ./conffiles ./postinst ./prerm
  tar --owner=0 --group=0 -czf "$stage/pkg/data.tar.gz" -C "$stage/data" .
  tar --owner=0 --group=0 -czf "$DIST_DIR/kwik-openwrt-${label}.ipk" -C "$stage/pkg" ./debian-binary ./control.tar.gz ./data.tar.gz
done

ls -lh "$DIST_DIR"
