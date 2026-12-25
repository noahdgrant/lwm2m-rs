#!/usr/bin/env bash
# The checks of the repository, the same locally and in CI. Needs cargo-deny.
# scripts/interop.sh has the tests against Leshan.
set -euo pipefail
cd "$(dirname "$0")/.."

run() {
  echo "==> $*"
  "$@"
}

run cargo fmt --all --check
run cargo clippy --workspace --all-targets --locked -- -D warnings
# cargo test leaves these out, and so does --all-targets.
run cargo clippy --package lwm2m-interop --test leshan --locked -- -D warnings
run cargo clippy -p lwm2m-tokio --no-default-features --all-targets --locked -- -D warnings
run cargo test --workspace --locked
# Proves the crates a device uses build without std.
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m-core -p lwm2m-client -p lwm2m-server
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features client
RUSTDOCFLAGS="-D warnings" run cargo doc --workspace --no-deps --locked
run cargo deny check
