#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.5.1}"
VERSION="${VERSION//\//-}"
VERSION_CLEAN="${VERSION#v}"
VERSION_CLEAN="${VERSION_CLEAN//_/-}"
case "$VERSION_CLEAN" in
  [0-9]*) DEB_VERSION="$VERSION_CLEAN" ;;
  *)      DEB_VERSION="0.0.0~${VERSION_CLEAN}" ;;
esac
UNAME_M="$(uname -m)"

case "$UNAME_M" in
  x86_64|amd64)
    TAR_ARCH="x86_64"
    DEB_ARCH="amd64"
    ;;
  aarch64|arm64)
    TAR_ARCH="arm64"
    DEB_ARCH="arm64"
    ;;
  *)
    TAR_ARCH="$UNAME_M"
    DEB_ARCH="$UNAME_M"
    ;;
esac

STAGE_TAR="build/pkg-tar/legacyfs-${VERSION}-linux-${TAR_ARCH}"
STAGE_DEB="build/pkg-deb/legacyfs_${DEB_VERSION}_${DEB_ARCH}"

rm -rf "build/pkg-tar" "build/pkg-deb"
mkdir -p "$STAGE_TAR" "$STAGE_DEB/DEBIAN"

# 1. Portable Linux tarball
make install WITH_FUSE=1 PREFIX="" DESTDIR="$(pwd)/$STAGE_TAR"
cp -p README.md LICENSE "$STAGE_TAR/"
tar -czf "legacyfs-${VERSION}-linux-${TAR_ARCH}.tar.gz" -C "build/pkg-tar" "legacyfs-${VERSION}-linux-${TAR_ARCH}"

# 2. Debian / Ubuntu .deb package (/usr/bin, /usr/sbin/mount.*, /usr/include, /usr/lib)
make install WITH_FUSE=1 PREFIX="/usr" DESTDIR="$(pwd)/$STAGE_DEB"
cat > "$STAGE_DEB/DEBIAN/control" <<EOF
Package: legacyfs
Version: ${DEB_VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Depends: libc6, zlib1g, fuse3
Maintainer: Chris Moriarty <1413232+cwmoriarty@users.noreply.github.com>
Homepage: https://github.com/cwmoriarty/legacyfs
Description: Read-only archival filesystem library, CLI, and FUSE3 mount helpers
 Bounds-checked C11 library, CLI inspector across 37 formats, and FUSE3 user-space
 mount driver with /usr/sbin/mount.<fstype> helpers (mount.reiserfs, mount.sysv,
 mount.ufs, mount.jfs, mount.minix, mount.romfs, mount.cramfs, mount.f2fs,
 mount.zfs, mount.bcachefs, mount.legacyfs).
EOF

if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --build --root-owner-group "$STAGE_DEB" "legacyfs_${DEB_VERSION}_${DEB_ARCH}.deb"
fi

if [ -x "$STAGE_DEB/usr/sbin/mount.reiserfs" ]; then
  "$STAGE_DEB/usr/sbin/mount.reiserfs" --version >/dev/null
fi
