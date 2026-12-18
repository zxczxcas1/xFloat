#!/bin/bash
# Проверить, что служба КОМПИЛИРУЕТСЯ под Windows, — с мака или Linux,
# без Windows и без MSVC.
#
# `cargo check` не линкует, поэтому линкер не нужен. Нужен только
# C-компилятор: build-скрипты ring и hidapi собирают свой C. Для проверки
# типов их объектники не нужны вовсе — подсовываем заглушку, которая
# кладёт пустой файл. Значит этот прогон говорит ровно одно: Rust-код
# под cfg(windows) сходится. Собирать настоящий exe — дело раннера
# Windows (release.yml, задание windows).
#
#   scripts/check-windows.sh            # служба и тесты
#   scripts/check-windows.sh --release  # любые флаги cargo check
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
STUB=$(mktemp -d)
trap 'rm -rf "$STUB"' EXIT

cat > "$STUB/cc" <<'E'
#!/bin/bash
# Заглушка компилятора: только пустой объектник на месте -o.
while [ $# -gt 0 ]; do
  case "$1" in -o) shift; : > "$1";; -Fo*) : > "${1#-Fo}";; esac
  shift
done
exit 0
E
cat > "$STUB/ar" <<'E'
#!/bin/bash
for a in "$@"; do
  case "$a" in -out:*|/OUT:*|/out:*) : > "${a#*:}"; exit 0;; *.a|*.lib) : > "$a"; exit 0;; esac
done
exit 0
E
chmod +x "$STUB/cc" "$STUB/ar"

rustup target add x86_64-pc-windows-msvc >/dev/null 2>&1 || true

cd "$SRC/rust"
CC_x86_64_pc_windows_msvc="$STUB/cc" \
AR_x86_64_pc_windows_msvc="$STUB/ar" \
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$SRC/rust/target}/check-windows" \
  cargo check --locked --target x86_64-pc-windows-msvc -p agent --all-targets "$@"
echo "служба под Windows компилируется"
