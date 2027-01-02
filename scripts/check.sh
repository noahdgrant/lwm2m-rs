#!/usr/bin/env bash
# The checks of the repository, the same locally and in CI. Needs cargo-deny.
# scripts/interop.sh has the tests against Leshan, and scripts/example.sh the example's build.
set -euo pipefail
cd "$(dirname "$0")/.."

run() {
  echo "==> $*"
  "$@"
}

# The tests that CONFORMANCE.md and conformance/ name are there, and the totals are right.
run scripts/conformance.sh --check
run cargo fmt --all --check
run cargo clippy --workspace --all-targets --locked -- -D warnings
# cargo test leaves these out, and so does --all-targets.
run cargo clippy --package lwm2m-interop --test leshan --locked -- -D warnings
run cargo clippy -p lwm2m-tokio --no-default-features --all-targets --locked -- -D warnings
# The other checks have the feature `cbc`, which is on by default.
run cargo clippy -p lwm2m-tokio --no-default-features --features dtls --all-targets --locked -- -D warnings
run cargo test -p lwm2m-tokio --no-default-features --features dtls --lib --locked dtls::
run cargo test --workspace --locked
# The tests of the workspace have the features of the client on, and a device may not.
run cargo clippy -p lwm2m-client --all-targets --locked -- -D warnings
run cargo test -p lwm2m-client --locked
# In the workspace another crate turns its DTLS on, with raw public keys.
run cargo clippy -p lwm2m-embassy --all-targets --locked -- -D warnings
run cargo clippy -p lwm2m-embassy --features dtls --all-targets --locked -- -D warnings
run cargo test -p lwm2m-embassy --features dtls --locked
run cargo test -p lwm2m-embassy --features proto-ipv6 --test client --locked
# Proves the crates a device uses build without std.
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m-core -p lwm2m-client -p lwm2m-server -p lwm2m-embassy
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features client
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features embassy,firmware-update,access-control
# As a device with DTLS has it: nothing calls getrandom, which does not build for this target.
RUSTFLAGS='--cfg getrandom_backend="custom"' run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features embassy,dtls
RUSTFLAGS='--cfg getrandom_backend="custom"' run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features embassy,raw-public-keys
run cargo clippy --locked -p lwm2m-embassy --no-default-features --features medium-ethernet,proto-ipv6 -- -D warnings
run cargo clippy --locked -p lwm2m-embassy --no-default-features --features dtls,medium-ethernet,proto-ipv6 -- -D warnings
RUSTDOCFLAGS="-D warnings" run cargo doc --workspace --no-deps --locked
run cargo deny check
for example in stm32-nucleo dwm3001cdk; do
  manifest="examples/$example/Cargo.toml"
  run cargo deny --manifest-path "$manifest" --config deny.toml check bans licenses sources
  run cargo deny --manifest-path "$manifest" --config examples/deny.toml check advisories
done
