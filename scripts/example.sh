#!/usr/bin/env bash
# Builds the example for a microcontroller, with the client, with bootstrap too, and without either,
# and says how much flash and RAM each takes. It does not run it.
set -euo pipefail
cd "$(dirname "$0")/../examples/stm32-nucleo"

run() {
  echo "==> $*"
  "$@"
}

run cargo fmt --check
for features in default bootstrap ""; do
  run cargo clippy --release --locked --no-default-features --features "$features" -- -D warnings
  run cargo build --release --locked --no-default-features --features "$features"
  # Flash is text and data, and RAM is data and bss. The rest of the RAM is for the stack.
  size target/thumbv7em-none-eabihf/release/stm32-nucleo |
    awk 'NR == 2 { print "flash: " $1 + $2 " bytes, RAM: " $2 + $3 " bytes" }'
done
