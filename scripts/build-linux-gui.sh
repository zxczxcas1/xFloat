#!/bin/bash
# Сборка Linux-GUI (Flutter x86_64) на выделенном хосте — НАТИВНО.
# Flutter не публикует arm64-SDK, поэтому GUI собирается на x86 Linux
# (любой x86_64-хост с Linux), а не в arm-виртуалке на маке.
#
#   HOST=user@192.0.2.10 ./scripts/build-linux-gui.sh
# Требует на хосте: Flutter той же версии, что на маке (см. flutter
# --version), GTK-девелоп-пакеты и libayatana-appindicator3-dev.
set -euo pipefail
HOST="${HOST:?укажи HOST=user@ip}"
SRC="$(cd "$(dirname "$0")/.." && pwd)/app"

echo "== пакую исходник =="
tar czf /tmp/xfloat-app.tgz -C "$SRC" --exclude=build --exclude=.dart_tool --exclude=linux .
scp /tmp/xfloat-app.tgz "$HOST:/tmp/"

echo "== сборка на $HOST =="
ssh "$HOST" 'bash -s' <<'REMOTE'
set -e
export PATH="$HOME/flutter/bin:$PATH"
rm -rf ~/xfloat-app && mkdir -p ~/xfloat-app
tar xzf /tmp/xfloat-app.tgz -C ~/xfloat-app 2>/dev/null
cd ~/xfloat-app
rm -f test/widget_test.dart          # шаблонный тест под старый MyApp
flutter create --platforms=linux . >/dev/null 2>&1
flutter pub get >/dev/null 2>&1
flutter build linux --release
B=build/linux/x64/release/bundle
ls -la $B/xfloat

# ── deb ──
P=/tmp/xfloat-gui-pkg; rm -rf $P
mkdir -p $P/opt/xfloat $P/usr/bin $P/usr/share/applications $P/DEBIAN
cp -r $B/* $P/opt/xfloat/
ln -sf /opt/xfloat/xfloat $P/usr/bin/xfloat-gui
cat > $P/usr/share/applications/xfloat.desktop <<D
[Desktop Entry]
Name=xFloat
Comment=Аппаратный агент секретов
Exec=/opt/xfloat/xfloat
Icon=xfloat
Type=Application
Categories=Utility;Security;
D
cat > $P/DEBIAN/control <<D
Package: xfloat
Version: 0.1.0
Architecture: amd64
Maintainer: xFloat
Depends: libgtk-3-0, libayatana-appindicator3-1 | libappindicator3-1
Description: xFloat — аппаратный агент секретов (GUI)
D
dpkg-deb --build --root-owner-group $P /tmp/xfloat_0.1.0_amd64.deb >/dev/null && echo "deb: /tmp/xfloat_0.1.0_amd64.deb"

# ── rpm (если есть rpmbuild) ──
if command -v rpmbuild >/dev/null; then
  R=~/rpmroot; rm -rf $R
  BR=$R/BUILDROOT/xfloat-0.1.0-1.x86_64
  mkdir -p $R/{BUILD,RPMS,SPECS} $BR/opt/xfloat $BR/usr/bin $BR/usr/share/applications
  cp -r $B/* $BR/opt/xfloat/
  ln -sf /opt/xfloat/xfloat $BR/usr/bin/xfloat-gui
  cp $P/usr/share/applications/xfloat.desktop $BR/usr/share/applications/
  cat > $R/SPECS/xfloat.spec <<S
Name: xfloat
Version: 0.1.0
Release: 1
Summary: xFloat GUI
License: Proprietary
BuildArch: x86_64
Requires: gtk3, libayatana-appindicator3
%description
xFloat — аппаратный агент секретов (GUI)
%files
/opt/xfloat
/usr/bin/xfloat-gui
/usr/share/applications/xfloat.desktop
%prep
%build
%install
S
  rpmbuild --define "_topdir $R" --buildroot $BR -bb $R/SPECS/xfloat.spec >/dev/null 2>&1 \
    && find $R/RPMS -name "*.rpm" -exec echo "rpm: {}" \;
fi
REMOTE
echo "готово: deb и rpm на $HOST"
