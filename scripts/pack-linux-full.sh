#!/bin/bash
# Один пакет, который ставит ВСЁ: окно, службу, расширение, автозапуск.
#
# Зачем отдельно от cargo-deb: тот собирает пакет ТОЛЬКО из агента, и
# правильно делает — служба сама по себе кому-то и нужна. А человеку с
# рабочим столом нужен один файл, после которого всё работает: окно в
# меню, служба поднята, расширение на диске, автозапуск включён.
#
# Собирать надо НА ЛИНУКСЕ и на x86: Flutter arm64-SDK под Linux не
# публикует вовсе, а кросс-компиляции проект не доверяет (DECISIONS).
#
#   scripts/pack-linux-full.sh [каталог-вывода]
#
# Ждёт готовыми:
#   rust/target/release/agent
#   app/build/linux/x64/release/bundle/
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$SRC/build}"
VER=$(python3 -c "import re,io;print(re.search(r'^version = \"([^\"]+)\"',io.open('$SRC/rust/Cargo.toml',encoding='utf-8').read(),re.M).group(1))")
AGENT="$SRC/rust/target/release/agent"
BUNDLE="$SRC/app/build/linux/x64/release/bundle"

[ -x "$AGENT" ] || { echo "нет собранного агента: $AGENT"; exit 1; }
[ -d "$BUNDLE" ] || { echo "нет собранного окна: $BUNDLE"; exit 1; }

mkdir -p "$OUT"
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT

# ── раскладка, одна на оба пакета ──
install -Dm755 "$AGENT"                      "$ROOT/usr/bin/xfloat-agent"
mkdir -p "$ROOT/opt/xfloat"
cp -r "$BUNDLE"/*                            "$ROOT/opt/xfloat/"
mkdir -p "$ROOT/usr/bin"
ln -sf /opt/xfloat/xfloat                    "$ROOT/usr/bin/xfloat"

# Обе точки входа — ссылка и .desktop — ведут на /opt/xfloat/xfloat, и
# кладёт его сюда Flutter по BINARY_NAME. Разойдись имя (так и было до
# 0.4.2: бандл звался secrets_yubikey) — пакет соберётся и поставится
# как ни в чём не бывало, а окно не откроется НИ из меню, НИ из
# терминала. Проверяем здесь, чтобы это не уезжало в релиз молча.
[ -x "$ROOT/opt/xfloat/xfloat" ] || {
  echo "в сборке окна нет бинаря xfloat — есть: $(ls "$ROOT/opt/xfloat")"
  echo "чинить в app/linux/CMakeLists.txt: set(BINARY_NAME \"xfloat\")"
  exit 1
}

# Помощник установки обновлений: зовётся окном через pkexec и сверяет
# подпись релиза уже от root (см. сам файл). Путь жёсткий — его знает
# окно (app/lib/platform.dart).
install -Dm755 "$SRC/rust/agent/packaging/xfloat-install-update" \
  "$ROOT/usr/libexec/xfloat/xfloat-install-update"

# TDLib (личный Telegram). Своя сборка из конвейера, той версии, с которой
# служба проверена: системного пакета tdlib нет ни в Ubuntu, ни в Fedora.
# Служба ищет её первой в /opt/xfloat/lib (tg_user.rs). Не собрана —
# пакет всё равно годен: Telegram-аккаунт тогда скажет «TDLib не найден».
TDJSON="${XFLOAT_TDJSON_SO:-$SRC/build/tdlib/lib/libtdjson.so}"
TD_DEB=""
TD_RPM=""
if [ -f "$TDJSON" ]; then
  install -Dm755 "$TDJSON" "$ROOT/opt/xfloat/lib/libtdjson.so"
  TD_DEB=", libssl3 | libssl3t64, zlib1g"
  TD_RPM=", openssl-libs, zlib"
  echo "TDLib: положена ($(du -h "$TDJSON" | cut -f1))"
else
  echo "TDLib: НЕ найдена ($TDJSON) — пакет без личного Telegram"
fi

install -Dm644 "$SRC/rust/agent/packaging/secrets-yubikey.service" \
  "$ROOT/usr/lib/systemd/user/secrets-yubikey.service"
install -Dm644 "$SRC/rust/agent/packaging/user-memlock.conf" \
  "$ROOT/etc/systemd/system/user@.service.d/xfloat-memlock.conf"

# Расширение: ставить его программно браузер не даёт, поэтому человеку
# показывают папку — и она обязана приехать вместе с пакетом. Путь ровно
# тот, где её ищет readiness.rs.
mkdir -p "$ROOT/usr/share/xfloat/extension/dist"
cp "$SRC/extension/manifest.json" "$SRC/extension/background.js" \
   "$SRC/extension/popup.html" "$SRC/extension/popup.css" "$SRC/extension/popup.js" \
   "$ROOT/usr/share/xfloat/extension/"
cp -r "$SRC/extension/icons" "$SRC/extension/fonts" "$ROOT/usr/share/xfloat/extension/"
cp "$SRC"/extension/dist/*.xpi "$ROOT/usr/share/xfloat/extension/dist/" 2>/dev/null || true

# Общий токен обновлений. Канал обновлений ОДИН на всех, а волты у людей
# разные — записью Vault такое не раздать: у каждого свой ключ и своё
# хранилище. Поэтому строка едет в пакете.
#
# Берём её из окружения и НИКОГДА из репозитория: в git её быть не
# должно. В CI это секрет прогона, на своей машине — переменная в
# командной строке.
#
# Права 0644 намеренно: служба работает от имени каждого человека, и
# прочесть файл она должна у любого. Значит и любой местный пользователь
# машины его прочтёт — поэтому класть сюда можно ТОЛЬКО токен на чтение
# релизов, которым и скачать-то можно лишь то, что уже стоит.
if [ -n "${XFLOAT_UPDATE_TOKEN:-}" ]; then
  printf '%s\n' "$XFLOAT_UPDATE_TOKEN" > "$ROOT/usr/share/xfloat/update-token"
  chmod 644 "$ROOT/usr/share/xfloat/update-token"
  echo "общий токен обновлений: положен (${#XFLOAT_UPDATE_TOKEN} символов)"
else
  echo "общий токен обновлений: НЕ задан — проверка будет искать запись в Vault"
fi

# Значок. Имя ОБЯЗАНО совпадать с идентификатором компонента AppStream
# (com.codenox.xfloat) — по нему магазин приложений его и ищет. Пока
# файл звался просто xfloat, окно установки показывало чужую шестерёнку:
# описание из metainfo читалось, а значок к нему не привязывался.
#
# Размеров кладём несколько, а не один: магазин берёт подходящий под
# свою плитку, список приложений — мелкий, а из одного большого система
# масштабирует сама и хуже. Вектор — для экранов любой плотности.
for sz in 64 128 256 512; do
  install -Dm644 "$SRC/app/macos/Runner/Assets.xcassets/AppIcon.appiconset/app_icon_${sz}.png" \
    "$ROOT/usr/share/icons/hicolor/${sz}x${sz}/apps/com.codenox.xfloat.png"
done
install -Dm644 "$SRC/design/xfloat-icon.svg" \
  "$ROOT/usr/share/icons/hicolor/scalable/apps/com.codenox.xfloat.svg"

# StartupWMClass обязан совпадать с классом окна, а его задаёт
# APPLICATION_ID: рабочая среда связывает окно со значком меню по этой
# строке. Имя бинаря тут ни при чём — окно зовёт g_set_prgname
# (app/linux/runner/my_application.cc), так что "xfloat" сюда писать
# нельзя, сколько бы ни назывался файл.
cat > /tmp/com.codenox.xfloat.desktop <<D
[Desktop Entry]
Name=xFloat
Comment=Аппаратный агент секретов
Exec=/opt/xfloat/xfloat
Icon=com.codenox.xfloat
Type=Application
Categories=Utility;Security;
StartupWMClass=com.codenox.secrets_yubikey
D
# Имя файла меню — тоже по идентификатору компонента: так рабочая среда
# связывает окно, значок и запись магазина в одно приложение.
install -Dm644 /tmp/com.codenox.xfloat.desktop \
  "$ROOT/usr/share/applications/com.codenox.xfloat.desktop"

# Описание для магазинов приложений (GNOME Software, KDE Discover). Без
# него окно установки показывает чужой значок, имя пакета строчными и
# «Для этого релиза нет подробностей» — всё, что человек видит ДО того,
# как решится поставить.
META="$SRC/app/packaging/com.codenox.xfloat.metainfo.xml"
install -Dm644 "$META" "$ROOT/usr/share/metainfo/com.codenox.xfloat.metainfo.xml"

# Верхняя запись <releases> обязана быть про эту самую версию. Разойдись
# они — магазин молча покажет подробности от прошлой, и заметить это
# некому: пакет соберётся, поставится и будет выглядеть исправным. Ровно
# тот же класс, что имя бинаря до 0.4.2.
TOP=$(sed -n 's/.*<release version="\([^"]*\)".*/\1/p' "$META" | head -1)
[ "$TOP" = "$VER" ] || {
  echo "версия в metainfo ($TOP) не совпадает с версией пакета ($VER)"
  echo "чинить в $META: добавить <release version=\"$VER\" date=\"…\">"
  exit 1
}

# Проверяем, если есть чем: на сборочной машине appstreamcli может и не
# быть, но там, где он есть, ошибку лучше поймать здесь, а не в магазине.
if command -v appstreamcli >/dev/null; then
  appstreamcli validate --no-net "$META" || {
    echo "metainfo не прошёл проверку appstreamcli"
    exit 1
  }
fi

# Автозапуск — от самой установки. Юнит ПОЛЬЗОВАТЕЛЬСКИЙ, а скрипт идёт
# от root: включить его конкретному человеку root не может, зато может
# включить для всех будущих сеансов. Ровно для этого есть --global.
POST='#!/bin/sh
set -e
systemctl --global enable secrets-yubikey.service >/dev/null 2>&1 || true
pkill -f "^/opt/xfloat/xfloat" 2>/dev/null || true
pkill -f "secrets-yubikey/hosts/" 2>/dev/null || true

command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -qf /usr/share/icons/hicolor 2>/dev/null || true
exit 0'

# ── deb ──
mkdir -p "$ROOT/DEBIAN"
printf '%s\n' "$POST" > "$ROOT/DEBIAN/postinst"
chmod 755 "$ROOT/DEBIAN/postinst"
cat > "$ROOT/DEBIAN/control" <<D
Package: xfloat
Version: $VER
Architecture: amd64
Maintainer: xFloat
Depends: libgtk-3-0, libayatana-appindicator3-1 | libappindicator3-1, pcscd, libpcsclite1, libccid$TD_DEB
Homepage: https://xfloat.code-nox.com
Description: xFloat — аппаратный менеджер секретов на YubiKey
 Пароли, ключи и токены живут внутри смарт-карты YubiKey. На диске
 секретов в открытом виде нет: хранилище открывает ключ в порту и
 запирает, когда ключ вынули.
 .
 Пакет ставит всё сразу — окно, службу, расширение браузера и
 автозапуск. Служба поднимается при первом запуске окна, в терминал
 ходить не нужно.
 .
 Внутри ещё: агент SSH на карте, второй канал в Telegram — подтвердить
 выдачу с телефона, рецепты, которые держат серверы в описанном виде, и
 резервная фраза из 24 слов на случай потери ключа.
D
DEB="$OUT/xfloat_${VER}_amd64.deb"
dpkg-deb --build --root-owner-group "$ROOT" "$DEB" >/dev/null
echo "deb: $DEB"

# ── rpm ──
# rpm собираем ТОЛЬКО на x86_64. Не перестраховка: rpm отказывается
# собирать пакет для чужой архитектуры даже с --target («No compatible
# architectures found for build»), и на arm-виртуалке шаг всё равно не
# пройдёт. Молчать об этом нельзя — иначе релиз недосчитается файла, а
# прогон останется зелёным.
if [ "$(uname -m)" != "x86_64" ]; then
  echo "rpm пропущен: собирается только на x86_64, здесь $(uname -m)"
elif command -v rpmbuild >/dev/null; then
  R=$(mktemp -d)
  mkdir -p "$R"/{BUILD,RPMS,SPECS}
  rm -rf "$ROOT/DEBIAN"
  cat > "$R/SPECS/xfloat.spec" <<S
Name: xfloat
Version: $VER
Release: 1
Summary: xFloat — аппаратный менеджер секретов на YubiKey
License: Proprietary
URL: https://xfloat.code-nox.com
BuildArch: x86_64
Requires: gtk3, libayatana-appindicator3, pcsc-lite, ccid$TD_RPM
%description
Пароли, ключи и токены живут внутри смарт-карты YubiKey. На диске
секретов в открытом виде нет: хранилище открывает ключ в порту и
запирает, когда ключ вынули.

Пакет ставит всё сразу — окно, службу, расширение браузера и автозапуск.
Служба поднимается при первом запуске окна, в терминал ходить не нужно.

Внутри ещё: агент SSH на карте, второй канал в Telegram — подтвердить
выдачу с телефона, рецепты, которые держат серверы в описанном виде, и
резервная фраза из 24 слов на случай потери ключа.
%files
/opt/xfloat
/usr/bin/xfloat
/usr/bin/xfloat-agent
/usr/libexec/xfloat
/usr/lib/systemd/user/secrets-yubikey.service
/etc/systemd/system/user@.service.d/xfloat-memlock.conf
/usr/share/xfloat
/usr/share/applications/com.codenox.xfloat.desktop
/usr/share/metainfo/com.codenox.xfloat.metainfo.xml
# Только СВОИ файлы, а не каталог целиком: /usr/share/icons/hicolor
# принадлежит системному пакету темы значков, и забирать его себе нам
# незачем. Звёздочку rpm раскроет при сборке.
/usr/share/icons/hicolor/*/apps/com.codenox.xfloat.*
%post
systemctl --global enable secrets-yubikey.service >/dev/null 2>&1 || true
pkill -f "^/opt/xfloat/xfloat" 2>/dev/null || true
pkill -f "secrets-yubikey/hosts/" 2>/dev/null || true

%prep
%build
%install
S
  # --target обязателен: без него rpmbuild отказывается собирать пакет
  # для чужой архитектуры («No compatible architectures found for build»)
  # — и на arm-виртуалке шаг молча пропадал.
  #
  # Вывод НЕ глушим: молчаливый шаг сегодня уже стоил половины релиза.
  if rpmbuild --target x86_64 --define "_topdir $R" --buildroot "$ROOT" \
       -bb "$R/SPECS/xfloat.spec" >/tmp/rpmbuild.log 2>&1; then
    for f in $(find "$R/RPMS" -name "*.rpm"); do
      cp "$f" "$OUT/"
      echo "rpm: $OUT/$(basename "$f")"
    done
  else
    echo "rpmbuild отказал:"; tail -8 /tmp/rpmbuild.log; exit 1
  fi
  rm -rf "$R"
else
  echo "rpm пропущен: нет rpmbuild"
fi
