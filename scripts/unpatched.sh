#!/usr/bin/env bash
# Tests lwm2m-tokio as those have it who depend on it: with rustls-webpki from crates.io, and not with
# the patch at the end of Cargo.toml, which Cargo takes only from the workspace that it builds.
#
# It does so in a copy, in target/unpatched, so that nothing here changes. There the tests of
# `dtls::tests::directory` do not run, which need the patch, and those of `dtls::tests::without_patch` do,
# which fail with it.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  echo "$1" >&2
  exit 1
}

patch="$(sed -n '/^\[patch\.crates-io\]$/,$p' Cargo.toml)"
[[ "$(wc -l <<<"$patch")" == 2 && "$patch" == *$'\n'"rustls-webpki = { git = "* ]] ||
  fail "The end of Cargo.toml is not the patch of rustls-webpki alone."
# Who uses the crate is told to write the same.
for page in README.md crates/lwm2m-tokio/README.md crates/lwm2m-tokio/src/lib.rs; do
  [[ "$(sed 's|^//! ||' "$page")" == *"$patch"* ]] || fail "$page does not have the patch of Cargo.toml."
done

# The copy has a target directory of its own beside it, which is kept.
copy="$PWD/target/unpatched/source"
export CARGO_TARGET_DIR="$PWD/target/unpatched/target"
rm -rf "$copy"
mkdir -p "$copy"
git ls-files -z --cached --others --exclude-standard |
  while IFS= read -r -d '' file; do [[ ! -e "$file" && ! -L "$file" ]] || printf '%s\0' "$file"; done |
  tar --create --null --no-recursion --files-from=- |
  tar --extract --directory "$copy"
cd "$copy"
sed -i '/^\[patch\.crates-io\]$/,$d' Cargo.toml

# The same version, where the newest that fits would change by itself.
version="$(sed -n 's/^rustls-webpki = { version = "\([0-9.]*\)".*/\1/p' Cargo.toml)"
[[ -n "$version" ]] || fail "Cargo.toml has no version of rustls-webpki."
cargo update --package rustls-webpki --precise "$version"
grep --after-context=2 '^name = "rustls-webpki"$' Cargo.lock |
  grep --quiet --fixed-strings 'registry+https://github.com/rust-lang/crates.io-index' ||
  fail "rustls-webpki is still not that of crates.io."

cargo test --package lwm2m-tokio --locked -- --include-ignored --skip dtls::tests::directory::
