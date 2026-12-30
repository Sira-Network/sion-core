#!/usr/bin/env bash
# flash_esp32s3.sh — Build and flash physical ESP32-S3 + SX1262 Village Mesh Node firmware (UC-36).
# Requires `espup` (xtensa-esp32s3-none-elf) and `espflash` plus a USB-connected ESP32-S3 board.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BOARD_DIR="${SCRIPT_DIR}/esp32s3-board"
PORT="${ESPFLASH_PORT:-/dev/ttyACM0}"

if ! command -v espflash >/dev/null 2>&1; then
  echo "espflash not found. Install with: cargo install espflash" >&2
  exit 1
fi
if [[ ! -f "${HOME}/export-esp.sh" ]]; then
  echo "Xtensa Rust toolchain not found. Install with: cargo install espup && espup install" >&2
  exit 1
fi
# shellcheck source=/dev/null
source "${HOME}/export-esp.sh"

cd "${BOARD_DIR}"
cargo build --release --target xtensa-esp32s3-none-elf
espflash flash --port "${PORT}" --monitor "target/xtensa-esp32s3-none-elf/release/esp32s3-vmn-board"
