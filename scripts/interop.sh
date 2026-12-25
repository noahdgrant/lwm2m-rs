#!/usr/bin/env bash
# The tests against Leshan, the same locally and in CI: scripts/interop.sh [cargo test arguments].
# Needs Linux and Java 17 or later. The network is only needed the first time.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v java >/dev/null; then
  if [[ -n "${CI:-}" ]]; then
    echo "The tests against Leshan need Java." >&2
    exit 1
  fi
  echo "SKIPPED: the tests against Leshan need Java, and there is none."
  exit 0
fi

version=2.0.0-M18
export LESHAN_JARS="${XDG_CACHE_HOME:-$HOME/.cache}/lwm2m-rs/leshan-$version"

fetch() {
  local name="$1" sha256="$2" file="$LESHAN_JARS/$1.jar" new
  if sha256sum --check --status <<<"$sha256  $file" 2>/dev/null; then return; fi
  echo "==> fetching Leshan's $name demo"
  mkdir -p "$LESHAN_JARS"
  # Moved into place once it is whole, for others that run at the same time.
  new="$(mktemp "$file.XXXXXX")"
  if ! curl --fail --silent --show-error --location \
    --retry 5 --retry-all-errors --connect-timeout 20 --max-time 120 --output "$new" \
    "https://repo1.maven.org/maven2/org/eclipse/leshan/leshan-demo-$name/$version/leshan-demo-$name-$version-jar-with-dependencies.jar" ||
    ! sha256sum --check --quiet <<<"$sha256  $new"; then
    rm -f "$new"
    echo "Leshan's $name demo could not be fetched." >&2
    exit 1
  fi
  mv "$new" "$file"
}

fetch bsserver 972a955e063afe4c01c9579fb1a8f292eaf12b2794fd6b4870d78a149c6bcfb3
fetch server 734b5b8487aa208847b676e7f543744998c6b6ab7bc154551220336d633b02da
fetch client 7519d31d94ef053aa9ccd269a12169b4d46f17cd7ffcdf1af437137114a59443

test=(cargo test --package lwm2m-interop --test leshan --locked)
"${test[@]}" --no-run

# Each test starts a Java process or two, which fight for the processor when there are many.
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-4}"

TMPDIR="$(mktemp -d)"
export TMPDIR
trap 'rm -rf "$TMPDIR"' EXIT

# As root of a user namespace the tests can make networks. The process namespace ends every
# process with the last one, whatever happens to them, and setpriv ends it with this script.
setpriv --pdeathsig KILL unshare --map-root-user --net --mount-proc --pid --fork --kill-child -- "${test[@]}" --offline "$@"
