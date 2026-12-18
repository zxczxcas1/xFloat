#!/bin/bash
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
EXT="$SRC/extension"
OUT="${1:-$SRC/build}"

[ -f "$EXT/manifest.json" ] || { echo "нет $EXT/manifest.json"; exit 1; }

VER=$(python3 -c "import json;print(json.load(open('$EXT/manifest.json'))['version'])")
ZIP="$OUT/xfloat-extension-$VER.zip"

mkdir -p "$OUT"
rm -f "$ZIP"

# Кладём только то, что расширению нужно в работе. README и служебное —
# мимо: лишние файлы удлиняют проверку и ничего не дают.
cd "$EXT"
zip -q -r -X "$ZIP" \
  manifest.json background.js webauthn-page.js webauthn-cs.js inline.js \
  popup.html popup.css popup.js icons fonts _locales \
  -x '*.DS_Store' '*/.*'

echo "пакет: $ZIP"
python3 - "$ZIP" <<'PY'
import json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
bad = z.testzip()
if bad:
    sys.exit(f"битый файл в архиве: {bad}")
m = json.loads(z.read("manifest.json"))
gecko = m.get("browser_specific_settings", {}).get("gecko", {})
# Имя в манифесте — __MSG_extName__: показываем, во что оно раскроется.
loc = m.get("default_locale")
if loc:
    msgs = json.loads(z.read(f"_locales/{loc}/messages.json"))
    for k in ("name", "description"):
        v = m.get(k, "")
        if v.startswith("__MSG_") and v.endswith("__"):
            key = v[6:-2]
            if key not in msgs:
                sys.exit(f"в _locales/{loc} нет ключа {key} из манифеста")
            m[k] = msgs[key]["message"]
    langs = sorted({n.split("/")[1] for n in z.namelist() if n.startswith("_locales/") and n.endswith("messages.json")})
    print(f"  языки     {', '.join(langs)} (по умолчанию {loc})")
print(f"  имя      {m['name']} {m['version']}")
print(f"  ID Firefox {gecko.get('id') or 'НЕТ — AMO потребует'}")
print(f"  min       {gecko.get('strict_min_version', '—')}")
print(f"  файлов    {len(z.namelist())}")
missing = [f for f in ("manifest.json", "background.js", "popup.html",
                      "_locales/en/messages.json", "_locales/ru/messages.json") if f not in z.namelist()]
if missing:
    sys.exit(f"в архиве не хватает: {missing}")
print("  проверка  архив цел, манифест читается")
PY

cat <<'EOF'

Дальше — вручную, это ваша учётная запись:

  1. addons.mozilla.org → войти → Developer Hub → Submit a New Add-on
  2. Выбрать «On your own» — это unlisted: Mozilla подпишет файл, но в
     публичный каталог НЕ выложит и в поиске его не будет.
  3. Загрузить архив выше. Дождаться подписи (обычно минуты, иногда до суток).
  4. Скачать подписанный .xpi из Developer Hub.
  5. Поставить: about:addons → шестерёнка → «Установить дополнение из файла»
     → выбрать .xpi. Оно встанет НАВСЕГДА и переживёт перезапуск.

После установки откройте Firefox и нажмите в мастере «Проверить»:
расширение выйдет на связь через мост, и мастер увидит его сам.
EOF
