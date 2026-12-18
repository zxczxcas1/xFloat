#!/bin/bash
# Сборка Linux-пакетов агента — НАТИВНО (принцип: собранное
# надо запускать, кросс-компиляции не доверяем).
#
# С мака: limactl shell "${LIMA_VM:-linux}" -- bash "${XFLOAT_SRC:-$HOME/src/xFloat}/scripts/build-linux.sh"
# Дом мака в Lima смонтирован только на чтение — target уводим в $HOME VM.
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
export CARGO_TARGET_DIR="$HOME/xfloat-target"

if command -v apt-get >/dev/null; then
  sudo apt-get update -q
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
    build-essential pkg-config libpcsclite-dev libudev-dev curl
elif command -v dnf >/dev/null; then
  sudo dnf install -y gcc pkgconf-pkg-config pcsc-lite-devel systemd-devel curl
fi

if ! command -v cargo >/dev/null; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y -q
fi
. "$HOME/.cargo/env" 2>/dev/null || true

cargo install cargo-deb cargo-generate-rpm --locked -q 2>/dev/null || true

cd "$SRC/rust"
echo "── сборка ──"
cargo build --release --locked
echo "── тесты ──"
cargo test --release --locked
echo "── selftest (крипта и привязки, без железа) ──"
"$CARGO_TARGET_DIR/release/agent" selftest
echo "── пакеты ──"
cargo deb -p agent --no-build --no-strip
cargo generate-rpm -p agent
echo
ls -la "$CARGO_TARGET_DIR"/debian/*.deb "$CARGO_TARGET_DIR"/generate-rpm/*.rpm
