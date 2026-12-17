#!/usr/bin/env bash
# Run from the repository root after build-linux.sh.
set -euo pipefail
dist=${1:?Specify the Linux dist directory}
version=$(python3 -c 'from password_safe.version import APP_VERSION; print(APP_VERSION)')
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
test -x "$dist/passwordSafe/passwordSafe"
root=$(mktemp -d)
mkdir -p "$root"/{DEBIAN,usr/{bin,lib,share/applications}}
cp -a "$dist/passwordSafe" "$root/usr/lib/passwordsafe"
ln -s ../lib/passwordsafe/passwordSafe "$root/usr/bin/passwordsafe"
cat > "$root/usr/share/applications/io.github.chikagonight.PasswordSafe.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=passwordSafe
Comment=Local password manager
Comment[ru]=Локальный менеджер паролей
Exec=passwordsafe
Icon=dialog-password
Terminal=false
Categories=Utility;
DESKTOP
cat > "$root/DEBIAN/control" <<CONTROL
Package: passwordsafe-chikagonight
Version: $version-1+ubuntu26.04
Architecture: amd64
Section: utils
Priority: optional
Maintainer: izisatori <chikagonight@users.noreply.github.com>
Depends: libc6 (>= 2.42), libxcb1, zlib1g, fonts-dejavu-core, fontconfig-config
Homepage: https://github.com/chikagonight/password_manager_v2
Description: Local password manager with an encrypted vault
CONTROL
chmod 755 "$root"
deb="$dist/passwordsafe-amd64.deb"
dpkg-deb --root-owner-group --build "$root" "$deb"
test "$(dpkg-deb -f "$deb" Package)" = passwordsafe-chikagonight
test "$(dpkg-deb -f "$deb" Version)" = "$version-1+ubuntu26.04"
test "$(dpkg-deb -f "$deb" Architecture)" = amd64
