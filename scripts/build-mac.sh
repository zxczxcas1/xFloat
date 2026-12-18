#!/bin/bash
# Сборка macOS: приложение + агент + расширение ОДНИМ бандлом.
#
# Зачем класть агента внутрь .app: на чистой машине демона ещё нет, и
# попросить его поставить себя невозможно — приложению нужен бинарь под
# рукой, чтобы выполнить install-daemon самому. Без этого мастер первого
# запуска упирается в тупик, а человек — в совет «выполните в терминале».
#
# Расширение кладём туда же: мастер показывает его папку кнопкой
# «Показать» и кладёт путь в буфер — браузер принимает расширение только
# из каталога, руками (ставить программно он не даёт без публикации).
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
APP="$SRC/app/build/macos/Build/Products/Release/xFloat.app"

echo "── агент ──"
cd "$SRC/rust"
cargo build --release --locked
cargo test --release --locked 2>&1 | grep -E "test result" || true

echo "── приложение ──"
cd "$SRC/app"
export PATH="$HOME/flutter/bin:$PATH"
# CocoaPods падает на не-UTF-8 локали.
LANG=en_US.UTF-8 flutter build macos --release

[ -d "$APP" ] || { echo "нет $APP"; exit 1; }

echo "── укладываем агента и расширение в бандл ──"
cp "$SRC/rust/target/release/agent" "$APP/Contents/MacOS/agent"
# Общий токен обновлений (только чтение релизов) — как в пакетах Linux и
# установщике Windows. Без него Мак проверял обновления лишь записью Vault
# с ТОЧНЫМ именем «update-bot», а её у людей нет — проверка молча не
# удавалась с августа по декабрь 2026.
if [ -n "${XFLOAT_UPDATE_TOKEN:-}" ]; then
  printf '%s\n' "$XFLOAT_UPDATE_TOKEN" > "$APP/Contents/Resources/update-token"
  echo "  общий токен обновлений: положен (${#XFLOAT_UPDATE_TOKEN} символов)"
else
  rm -f "$APP/Contents/Resources/update-token"
  echo "  ВНИМАНИЕ: XFLOAT_UPDATE_TOKEN не задан — Мак без записи Vault обновления не увидит"
fi
rm -rf "$APP/Contents/Resources/extension"
cp -R "$SRC/extension" "$APP/Contents/Resources/extension"
# Инструменты разработки в бандл не едут: обход панелей и стенд попапа
# человеку не нужны, а место и внимание занимают.
rm -rf "$APP/Contents/Resources/extension/test"

# Telegram (TDLib) едет внутри приложения: человеку не нужен ни brew, ни
# терминал. Берём собранную brew-библиотеку с этой машины вместе с её
# OpenSSL и перешиваем ссылки на соседей по папке Frameworks. Нет TDLib
# на сборочной машине — собираем без него (служба тогда просто скажет,
# что Telegram недоступен), но громко предупреждаем.
TD=$(brew --prefix tdlib 2>/dev/null)/lib/libtdjson.dylib
FW="$APP/Contents/Frameworks"
rm -f "$FW"/libtdjson.dylib "$FW"/libssl.*.dylib "$FW"/libcrypto.*.dylib
if [ -f "$TD" ]; then
  echo "── TDLib в бандл ──"
  mkdir -p "$FW"
  cp -L "$TD" "$FW/libtdjson.dylib"; chmod u+w "$FW/libtdjson.dylib"
  install_name_tool -id @loader_path/libtdjson.dylib "$FW/libtdjson.dylib"
  for dep in $(otool -L "$FW/libtdjson.dylib" | awk '/\/opt\/homebrew|\/usr\/local\/opt/ {print $1}'); do
    b=$(basename "$dep")
    [ -f "$FW/$b" ] || { cp -L "$dep" "$FW/$b"; chmod u+w "$FW/$b"; install_name_tool -id "@loader_path/$b" "$FW/$b"; }
    install_name_tool -change "$dep" "@loader_path/$b" "$FW/libtdjson.dylib"
  done
  # OpenSSL сам ссылается на свой libcrypto по brew-пути — тоже на соседа.
  for lib in "$FW"/libssl.*.dylib; do
    [ -f "$lib" ] || continue
    for dep in $(otool -L "$lib" | awk '/\/opt\/homebrew|\/usr\/local\/opt/ {print $1}'); do
      b=$(basename "$dep")
      [ -f "$FW/$b" ] || { cp -L "$dep" "$FW/$b"; chmod u+w "$FW/$b"; install_name_tool -id "@loader_path/$b" "$FW/$b"; }
      install_name_tool -change "$dep" "@loader_path/$b" "$lib"
    done
  done
  if otool -L "$FW"/lib{tdjson,ssl,crypto}*.dylib | grep -q "/opt/homebrew\|/usr/local/opt"; then
    echo "TDLib: остались ссылки на brew"; exit 1
  fi
else
  echo "!! TDLib на этой машине нет (brew install tdlib) — Telegram в сборку не попал"
fi

# Подпись: класть файлы в подписанный бандл — значит сломать подпись, и
# дальше её сломанность всплывёт в самом неудобном месте. Пересобираем
# ad-hoc (Apple Developer ID для своей машины не нужен; белый список
# клиентов сокета работает и по ad-hoc-подписи — см. codesign.rs).
# Вложенное подписываем ПЕРВЫМ: подпись бандла считает его содержимое.
# Своя подпись: самоподписанный сертификат «xFloat Code Signing» в связке
# ключей (без Apple Developer ID). Личность приложения не меняется между
# сборками: разрешения macOS (Универсальный доступ) не слетают, а белый
# список клиентов службы опознаёт «подписано моим сертификатом». Плюс
# hardened runtime: к процессу не подцепиться отладчиком и не подсунуть
# библиотеку через DYLD_INSERT_LIBRARIES. Нет сертификата — ad-hoc, как раньше.
IDENT="${XFLOAT_SIGN_ID:-xFloat Code Signing}"
if security find-identity -v -p codesigning | grep -q "\"$IDENT\""; then
  SIGN="$IDENT"; RT=(--options runtime --timestamp=none)
  echo "── подпись: $IDENT + hardened runtime ──"
else
  SIGN="-"; RT=()
  echo "── подпись (ad-hoc: сертификата «$IDENT» нет) ──"
fi
for f in "$APP/Contents/Frameworks/"*.dylib; do
  [ -f "$f" ] && codesign --force --sign "$SIGN" "${RT[@]}" "$f"
done
for f in "$APP/Contents/Frameworks/"*.framework; do
  codesign --force --sign "$SIGN" "${RT[@]}" "$f"
done
# Службе разрешено грузить библиотеки без Apple Team ID — ради TDLib в
# Frameworks (у самоподписанного сертификата команды нет). Подпись каждой
# такой библиотеки служба сверяет с собственной сама (codesign.rs).
codesign --force --sign "$SIGN" "${RT[@]}" --entitlements "$SRC/rust/agent/agent.entitlements" --identifier com.code-nox.xfloat.agent "$APP/Contents/MacOS/agent"
codesign --force --sign "$SIGN" "${RT[@]}" --entitlements "$SRC/app/macos/Runner/Release.entitlements" "$APP"
codesign --verify --deep --strict "$APP" && echo "подпись целая"

echo
echo "готово: $APP"
echo "  агент      $("$APP/Contents/MacOS/agent" readiness --json 2>/dev/null | head -c 40)…"
echo "  расширение $(ls "$APP/Contents/Resources/extension" | wc -l | tr -d ' ') файлов"
echo
echo "Запустить: open \"$APP\""
