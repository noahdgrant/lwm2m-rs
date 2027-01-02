#!/usr/bin/env bash
# Builds the examples for microcontrollers, each with several sets of features, and says how much
# flash and RAM they take. It does not run them.
set -euo pipefail
cd "$(dirname "$0")/../examples"

run() {
  echo "==> $*"
  "$@"
}

log=$(mktemp)
trap 'rm -f "$log"' EXIT

# Says why a build has failed, where the linker only says by how many bytes.
explain() {
  if grep -q "will not fit in region 'FLASH'" "$log"; then
    echo "$1 with the features \"$2\" no longer fits into the flash of its chip: the linker says above by" \
      "how much. Something that it uses has grown. With raw-public-keys fewer than 5 KiB were left: see" \
      "the README of the example." >&2
  fi
  exit 1
}

# The arguments are the example, and the features of each of its builds.
build() {
  local name="$1" features
  shift
  cd "$name"
  run cargo fmt --check
  for features in "$@"; do
    run cargo clippy --release --locked --no-default-features --features "$features" -- -D warnings
    run cargo build --release --locked --no-default-features --features "$features" 2>&1 | tee "$log" ||
      explain "$name" "$features"
    # Flash is text and data, and RAM is data and bss. The rest of the RAM is for the stack.
    size "target/thumbv7em-none-eabihf/release/$name" |
      awk 'NR == 2 { print "flash: " $1 + $2 " bytes, RAM: " $2 + $3 " bytes" }'
  done
  cd ..
}

build stm32-nucleo default bootstrap dtls bootstrap,dtls ""
build dwm3001cdk default "" queue-mode soak soak,queue-mode
# With DTLS it does not fit into the flash otherwise.
CARGO_PROFILE_RELEASE_OPT_LEVEL=z build dwm3001cdk dtls soak,dtls raw-public-keys
