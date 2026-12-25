#!/usr/bin/env bash
# Publishes the crates on crates.io: scripts/publish.sh [--dry-run | --yes]. The release workflow
# runs it with --yes, which does not ask. --dry-run builds every package and uploads nothing. Needs
# jq, and to publish also gh, curl and a token for crates.io.
#
# What cannot be taken back is the upload: a version can be yanked, but not replaced. So it publishes
# only the commit that has the tag of the version, and only once CI has passed there.
#
# If it stops half-way, run it again: it leaves out what is on crates.io already.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  echo "$1" >&2
  exit 1
}

mkdir -p target
work="$(mktemp -d "$PWD/target/publish.XXXXXX")"
trap 'rm -rf "$work"' EXIT
# Cargo keeps what it unpacks to build it, by the version and this directory. In one that was used
# before, it would build an older package of the same version.
export CARGO_TARGET_DIR="$work/target"

# Every crate without `publish = false`. cargo puts them in the order of their dependencies.
crates="$(cargo metadata --no-deps --locked --format-version 1 |
  jq --raw-output '.packages[] | select(.publish != []) | "\(.name) \(.version)"')"
[[ -n "$crates" ]] || fail "There is no crate to publish."
version="$(sed -n 's/^lwm2m-core //p' <<<"$crates")"

# Cargo sees to the versions that the crates have of each other, and not to the one in this README.
grep --quiet --fixed-strings "lwm2m-core = \"=$version\"" crates/lwm2m-core/README.md ||
  fail "crates/lwm2m-core/README.md does not have the version $version."

ask=true
case "${1:-}" in
  --dry-run)
    cargo publish --workspace --locked --dry-run
    exit
    ;;
  --yes) ask=false ;;
  "") ;;
  *) fail "usage: scripts/publish.sh [--dry-run | --yes]" ;;
esac

[[ -z "$(git status --porcelain)" ]] || fail "There are changes that are not committed."
commit="$(git rev-parse HEAD)"
git tag --points-at HEAD | grep --quiet --line-regexp --fixed-strings "v$version" ||
  fail "This commit does not have the tag v$version."

# Whether crates.io has this version, yanked or not.
is_published() {
  local name="$1" version="$2" status
  # The path that the index has names of 4 letters or more at.
  status="$(curl --silent --show-error --location --retry 3 --output "$work/answer" --write-out '%{http_code}' \
    "https://index.crates.io/${name:0:2}/${name:2:2}/$name")" || fail "crates.io cannot be reached."
  case "$status" in
    200) jq --slurp --exit-status --arg version "$version" 'any(.vers == $version)' "$work/answer" >/dev/null ;;
    404) return 1 ;;
    *) fail "crates.io answered $status for $name." ;;
  esac
}

# Sets `left`, and `exclude` for cargo.
look() {
  local name version
  exclude=()
  left=()
  while read -r name version; do
    if is_published "$name" "$version"; then
      exclude+=(--exclude "$name")
    else
      left+=("$name $version")
    fi
  done <<<"$crates"
}

look
if [[ ${#left[@]} == 0 ]]; then
  echo "There is nothing left to publish."
  exit 0
fi

# The release is made by the same push that starts CI, so that may still run.
for _ in {1..60}; do
  checks="$(gh api --method GET "repos/{owner}/{repo}/commits/$commit/check-runs" \
    -f check_name="All checks" -f filter=latest --jq '.check_runs[].conclusion // empty')"
  [[ -z "$checks" ]] || break
  echo "Waiting for CI on $commit."
  sleep 30
done
[[ "$checks" == success ]] || fail "CI has not passed on $commit."

echo "To publish from $commit:"
printf '  %s\n' "${left[@]}"
if [[ "$ask" == true ]]; then
  read -r -p "This cannot be undone. Type 'publish' to go on: " answer
  [[ "$answer" == publish ]] || fail "Nothing was published."
fi

# CI has built the packages of this commit. Without --no-verify the build scripts of all dependencies
# would run here, with the token for crates.io in their environment.
until cargo publish --workspace --locked --no-verify "${exclude[@]}"; do
  before=${#left[@]}
  look
  [[ ${#left[@]} != 0 ]] || break
  # crates.io takes 5 new crates at once, and then one every 10 minutes. Any other fault stays when
  # nothing was published.
  [[ ${#left[@]} -lt $before ]] || fail "cargo failed, and published nothing. Not published yet: ${left[*]}"
  echo "Published $((before - ${#left[@]})). Going on in 11 minutes with: ${left[*]}"
  sleep 660
done
echo "All crates are published."
