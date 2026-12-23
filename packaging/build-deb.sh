#!/bin/sh
# Builds dist/sharehunt_<version>_all.deb from the source tree.
# Needs: dpkg-deb, fakeroot. Version is read from sharehunt/__init__.py (VERSION).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
cd "$ROOT"

VER=$(python3 -c "import re; print(re.search(r'VERSION *= *\"([^\"]+)\"', open('sharehunt/__init__.py').read()).group(1))")
PKG="sharehunt"
B="build/${PKG}_${VER}"

rm -rf "$B"
mkdir -p "$B/DEBIAN" \
         "$B/usr/bin" \
         "$B/usr/share/sharehunt" \
         "$B/usr/share/applications" \
         "$B/usr/share/icons/hicolor/scalable/apps"

# Python package
cp -r sharehunt "$B/usr/share/sharehunt/sharehunt"
find "$B/usr/share/sharehunt" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true

# Launcher
cat > "$B/usr/bin/sharehunt" <<'SH'
#!/bin/sh
exec env PYTHONPATH=/usr/share/sharehunt python3 -m sharehunt "$@"
SH
chmod 755 "$B/usr/bin/sharehunt"

# Desktop entry + icon
cp packaging/com.sharehunt.App.desktop "$B/usr/share/applications/"
cp packaging/com.sharehunt.App.svg "$B/usr/share/icons/hicolor/scalable/apps/"

# Maintainer scripts: refresh desktop + icon caches
cat > "$B/DEBIAN/postinst" <<'SH'
#!/bin/sh
set -e
[ -x /usr/bin/update-desktop-database ] && update-desktop-database -q /usr/share/applications || true
[ -x /usr/bin/gtk-update-icon-cache ] && gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
exit 0
SH
cp "$B/DEBIAN/postinst" "$B/DEBIAN/postrm"
chmod 755 "$B/DEBIAN/postinst" "$B/DEBIAN/postrm"

SZ=$(du -ks "$B/usr" | cut -f1)
cat > "$B/DEBIAN/control" <<EOF
Package: $PKG
Version: $VER
Architecture: all
Maintainer: ShareHunt authors <sharehunt@localhost>
Section: net
Priority: optional
Depends: python3 (>= 3.10), python3-gi, gir1.2-gtk-4.0 (>= 4.10), gir1.2-adw-1
Recommends: smbclient, nfs-common
Suggests: curl, rsync, openssh-client, tnftp | ftp, redis-tools, default-mysql-client, postgresql-client, snmp, ldap-utils
Replaces: paylasim-tarayici
Conflicts: paylasim-tarayici
Installed-Size: $SZ
Description: ShareHunt — share and service scanner for authorized internal tests
 Scans an IP range for SMB, NFS, FTP, HTTP and many other services and lists
 the open and accessible shares. GTK4/libadwaita desktop app with Turkish and
 English UI. Use only on networks you are authorized to test.
EOF

mkdir -p dist
fakeroot dpkg-deb --build "$B" "dist/sharehunt_${VER}_all.deb"
echo "Built dist/sharehunt_${VER}_all.deb"
