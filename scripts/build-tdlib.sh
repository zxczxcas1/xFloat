#!/bin/bash
set -euo pipefail

VER=1.8.71
SHA=ca92c4f7f984ca2105c7870d13cee5855a3f935a3d46c081ed9fd8a417d1c1ae
URL="https://github.com/tdlib/td/archive/refs/tags/v${VER}.tar.gz"

SRC="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$SRC/build/tdlib}"
JOBS="${TDLIB_JOBS:-2}"

if [ -f "$OUT/lib/libtdjson.so" ] && [ "$(cat "$OUT/VERSION" 2>/dev/null)" = "$VER" ]; then
  echo "TDLib $VER уже собрана: $OUT/lib/libtdjson.so"
  exit 0
fi

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

curl -fsSL --retry 5 -o "$W/td.tar.gz" "$URL"
GOT=$(sha256sum "$W/td.tar.gz" | cut -d' ' -f1)
if [ "$GOT" != "$SHA" ]; then
  echo "сумма архива TDLib не совпала: $GOT (ждали $SHA)"
  exit 1
fi
tar -xzf "$W/td.tar.gz" -C "$W"
cd "$W/td-${VER}"

mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$OUT" \
  -DTD_ENABLE_LTO=OFF
cmake --build . --target tdjson -j "$JOBS"

mkdir -p "$OUT/lib"
# Настоящий файл, а не цепочка ссылок libtdjson.so → .so.1.8.71: в пакет
# едет один файл, и служба грузит его по одному имени.
cp -L "$(find . -maxdepth 1 -name 'libtdjson.so*' | head -1)" "$OUT/lib/libtdjson.so"
strip --strip-unneeded "$OUT/lib/libtdjson.so" || true
echo "$VER" > "$OUT/VERSION"

# Проверка: OpenSSL — именно третий (libssl.so.3), его и требует пакет.
ldd "$OUT/lib/libtdjson.so"
if ! ldd "$OUT/lib/libtdjson.so" | grep -q "libssl.so.3"; then
  echo "TDLib слинкована не с libssl.so.3 — зависимость пакета не совпадёт"
  exit 1
fi
echo "TDLib $VER: $OUT/lib/libtdjson.so ($(du -h "$OUT/lib/libtdjson.so" | cut -f1))"
