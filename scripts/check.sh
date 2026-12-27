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

# The table of totals that the rows of CONFORMANCE.md add up to. The headings say which items of
# 1.1.1 are in the list of Transport, or in both.
totals() {
  awk -F ' *[|] *' '
    function add(list, items, have) {
      count[list, "M", have] += gsub(/-(C|S|BS)-M/, "&", items)
      count[list, "O", have] += gsub(/-(C|S|BS)-O/, "&", items)
    }
    function line(list,   i, n, sum, text) {
      for (i = 1; i <= 6; i++) {
        n = count[list, i <= 3 ? "M" : "O", state[(i - 1) % 3 + 1]] + 0
        if (list != "All") all[i] += n; else n = all[i]
        sum += n
        text = text " " n " |"
      }
      if (sum) print "| " list " |" text
    }
    /^##/ { transport = /in Transport/; core = !/in Transport only/ }
    /^## / { part = substr($0, 4) }
    $5 ~ /^(Yes|Partly|No)$/ {
      add(part ", LwM2M 1.0.2", $3, $5)
      if (core) add(part ", Core 1.1.1", $4, $5)
      if (transport) add(part ", Transport 1.1.1", $4, $5)
    }
    END {
      split("Yes Partly No", state, " ")
      parts = split("Client,Server,Bootstrap server", name, ",")
      lists = split("LwM2M 1.0.2,Core 1.1.1,Transport 1.1.1", of, ",")
      print "| | Mandatory: yes | partly | no | Optional: yes | partly | no |"
      print "|---|---|---|---|---|---|---|"
      for (p = 1; p <= parts; p++) for (l = 1; l <= lists; l++) line(name[p] ", " of[l])
      line("All")
    }' CONFORMANCE.md
}

totals_are_right() {
  local right
  right=$(totals)
  if [ "$(sed -n '/^| | Mandatory/,/^| All /p' CONFORMANCE.md)" != "$right" ]; then
    printf 'The totals of CONFORMANCE.md are not those of its rows, which are:\n%s\n' "$right" >&2
    return 1
  fi
}

run tests_exist
run totals_are_right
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
# In the workspace another crate turns its DTLS on.
run cargo clippy -p lwm2m-embassy --all-targets --locked -- -D warnings
run cargo test -p lwm2m-embassy --features proto-ipv6 --test client --locked
# Proves the crates a device uses build without std.
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m-core -p lwm2m-client -p lwm2m-server -p lwm2m-embassy
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features client
run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features embassy,firmware-update,access-control
# As a device with DTLS has it: nothing calls getrandom, which does not build for this target.
RUSTFLAGS='--cfg getrandom_backend="custom"' run cargo build --locked --target thumbv7em-none-eabihf -p lwm2m --no-default-features --features embassy,dtls
run cargo clippy --locked -p lwm2m-embassy --no-default-features --features medium-ethernet,proto-ipv6 -- -D warnings
run cargo clippy --locked -p lwm2m-embassy --no-default-features --features dtls,medium-ethernet,proto-ipv6 -- -D warnings
RUSTDOCFLAGS="-D warnings" run cargo doc --workspace --no-deps --locked
run cargo deny check
for example in stm32-nucleo dwm3001cdk; do
  manifest="examples/$example/Cargo.toml"
  run cargo deny --manifest-path "$manifest" --config deny.toml check bans licenses sources
  run cargo deny --manifest-path "$manifest" --config examples/deny.toml check advisories
done
