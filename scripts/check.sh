#!/usr/bin/env bash
# The checks of the repository, the same locally and in CI. Needs cargo-deny.
# scripts/interop.sh has the tests against Leshan, and scripts/example.sh the example's build.
set -euo pipefail
cd "$(dirname "$0")/.."

run() {
  echo "==> $*"
  "$@"
}

# The tests that CONFORMANCE.md names. It also has names of fields and functions, which are to be
# there too.
tests_exist() {
  local name missing=0
  # shellcheck disable=SC2016 # The backticks are of the page.
  for name in $(grep -oE '`[a-z0-9]+(_[a-z0-9]+)+`' CONFORMANCE.md | tr -d '`' | sort -u); do
    if ! grep -rqE --include='*.rs' "fn $name\(|pub $name: " crates tests; then
      echo "CONFORMANCE.md names what is not there: $name" >&2
      missing=1
    fi
  done
  return "$missing"
}

run tests_exist
run cargo fmt --all --check
run cargo clippy --workspace --all-targets --locked -- -D warnings
# cargo test leaves these out, and so does --all-targets.
run cargo clippy --package lwm2m-interop --test leshan --locked -- -D warnings
run cargo clippy -p lwm2m-tokio --no-default-features --all-targets --locked -- -D warnings
run cargo test --workspace --locked
# The tests of the workspace have the features of the client on, and a device may not.
run cargo clippy -p lwm2m-client --all-targets --locked -- -D warnings
run cargo test -p lwm2m-client --locked
run cargo test -p lwm2m-embassy --features proto-ipv6 --test client --locked
# Proves the crates a device uses build without std.
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m-core -p lwm2m-client -p lwm2m-server -p lwm2m-embassy
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features client
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features embassy,firmware-update,access-control
run cargo clippy --locked -p lwm2m-embassy --no-default-features --features medium-ethernet,proto-ipv6 -- -D warnings
RUSTDOCFLAGS="-D warnings" run cargo doc --workspace --no-deps --locked
run cargo deny check
for example in stm32-nucleo dwm3001cdk; do
  manifest="examples/$example/Cargo.toml"
  run cargo deny --manifest-path "$manifest" --config deny.toml check bans licenses sources
  run cargo deny --manifest-path "$manifest" --config examples/deny.toml check advisories
done
