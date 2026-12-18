#!/bin/bash
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
KEY="${XFLOAT_RELEASE_KEY:-$HOME/.config/xfloat-release/release-signing}"
PIN="$SRC/rust/agent/packaging/release-signing.pub"

if [ -e "$KEY" ]; then
  echo "ключ уже есть: $KEY"
  echo "открытая часть: $(cat "$KEY.pub")"
  grep -qF "$(cut -d' ' -f2 "$KEY.pub")" "$PIN" \
    && echo "и он уже в $PIN" \
    || echo "в $PIN его НЕТ — допишите строку выше вручную"
  exit 0
fi

mkdir -p "$(dirname "$KEY")"
chmod 700 "$(dirname "$KEY")"
echo "Сейчас ssh-keygen спросит парольную фразу — задайте её (пустая = ключ открытым файлом)."
ssh-keygen -t ed25519 -C "xfloat-release $(date +%Y-%m-%d)" -f "$KEY"
chmod 600 "$KEY"

printf '%s\n' "$(cat "$KEY.pub")" >> "$PIN"
echo
echo "Готово."
echo "  закрытый ключ: $KEY   (НЕ в git, НЕ в CI; копию — офлайн)"
echo "  открытый ключ дописан в: $PIN"
echo
echo "Дальше: закоммитить $PIN и выпустить релиз. Подписывать — scripts/release-sign.sh vX.Y.Z"
