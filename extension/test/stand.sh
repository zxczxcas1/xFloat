#!/bin/bash
# Стенд попапа: посмотреть на него ГЛАЗАМИ, без браузерных API, демона и
# ключа. Собирает копию расширения, подкладывает подменённый `browser.*`
# со ста пятнадцатью выдуманными записями и поднимает на ней сервер.
#
# Зачем: попап Firefox упирается в 600 точек по высоте, и это потолок, а
# не рекомендация. Мерить надо замером, а не на глаз:
#   document.body.getBoundingClientRect().height
# Через этот же стенд проверяются обе темы (?t=paper / ?t=brass), поиск,
# сортировка и раскладка строк с длинными именами.
set -euo pipefail

EXT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-/tmp/xfloat-popup-stand}"
PORT="${2:-8731}"

rm -rf "$OUT"
mkdir -p "$OUT"
cp -R "$EXT"/. "$OUT"/
rm -rf "$OUT/dist" "$OUT/test" "$OUT/README.md"
cp "$EXT/test/stand-stub.js" "$OUT/stub.js"

# Подмена подключается ПЕРЕД popup.js — он читает `browser.*` сразу.
python3 - "$OUT/popup.html" <<'PY'
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
tag = '<script src="popup.js"></script>'
assert tag in s, "в popup.html не нашёлся тег popup.js — стенд надо чинить"
open(p, "w", encoding="utf-8").write(s.replace(tag, '<script src="stub.js"></script>\n    ' + tag))
PY

echo "стенд: http://127.0.0.1:$PORT/popup.html   (светлая тема: ?t=paper)"
cd "$OUT" && exec python3 -m http.server "$PORT"
