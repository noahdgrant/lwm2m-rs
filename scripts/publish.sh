#!/usr/bin/env bash
# Publishes the crates on crates.io: scripts/publish.sh [--dry-run]. Only a person runs it without
# --dry-run, which builds every package and uploads nothing. Needs jq, and to publish also gh, curl
# and a token from `cargo login`.
#
# What cannot be taken back is the upload: a version can be yanked, but not replaced. So put the date
# in CHANGELOG.md first.
#
# If it stops half-way, run it again: it leaves out what is on crates.io already, and publishes the
# rest only from the commit that the first came from. It stops the first time when there are more
# than 5 crates: crates.io takes 5 new ones at once, and then one every 10 minutes.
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

# Cargo sees to the versions that the crates have of each other, and not to the one in this README.
core="$(sed -n 's/^lwm2m-core //p' <<<"$crates")"
grep --quiet --fixed-strings "lwm2m-core = \"=$core\"" crates/lwm2m-core/README.md ||
  fail "crates/lwm2m-core/README.md does not have the version $core."

case "${1:-}" in
  --dry-run)
    cargo publish --workspace --locked --dry-run
    exit
    ;;
  "") ;;
  *) fail "usage: scripts/publish.sh [--dry-run]" ;;
esac

[[ -z "$(git status --porcelain)" ]] || fail "There are changes that are not committed."
git fetch --quiet origin main
commit="$(git rev-parse HEAD)"

# Downloads to $work/answer, and prints the status.
get() {
  curl --silent --show-error --location --retry 3 --output "$work/answer" --write-out '%{http_code}' "$1"
}

# Whether crates.io has this version, yanked or not.
is_published() {
  local name="$1" version="$2" status
  # The path that the index has names of 4 letters or more at.
  status="$(get "https://index.crates.io/${name:0:2}/${name:2:2}/$name")" || fail "crates.io cannot be reached."
  case "$status" in
    200) jq --slurp --exit-status --arg version "$version" 'any(.vers == $version)' "$work/answer" >/dev/null ;;
    404) return 1 ;;
    *) fail "crates.io answered $status for $name." ;;
  esac
}

# The commit that a published version was made from. Cargo puts it in each package.
commit_of() {
  local name="$1" version="$2" status
  status="$(get "https://static.crates.io/crates/$name/$name-$version.crate")" || return 1
  [[ "$status" == 200 ]] || return 1
  tar --extract --gzip --to-stdout --file "$work/answer" "$name-$version/.cargo_vcs_info.json" |
    jq --raw-output --exit-status .git.sha1
}

# Sets `published` and `left`, and `exclude` for cargo.
look() {
  local name version
  published=()
  exclude=()
  left=()
  while read -r name version; do
    if is_published "$name" "$version"; then
      published+=("$name $version")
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

for crate in "${left[@]}"; do
  version="${crate#* }"
  grep --quiet --extended-regexp "^## \[${version//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md ||
    fail "CHANGELOG.md has no date for $version."
done

first_commit=""
for crate in "${published[@]}"; do
  first_commit="$(commit_of "${crate% *}" "${crate#* }")" || fail "The commit that $crate came from is not known."
  echo "$crate is on crates.io already, from $first_commit."
  [[ "$commit" == "$first_commit" ]] ||
    fail "The rest has to come from there too: git switch --detach $first_commit"
done

if [[ -z "$first_commit" ]]; then
  [[ "$(git branch --show-current)" == main ]] || fail "This is not main."
  [[ "$commit" == "$(git rev-parse origin/main)" ]] || fail "This is not the main of origin."
else
  # Main may have moved since the first run.
  git merge-base --is-ancestor "$commit" origin/main || fail "This commit is not in the main of origin."
fi
checks="$(gh api --method GET "repos/{owner}/{repo}/commits/$commit/check-runs" \
  -f check_name="All checks" -f filter=latest --jq '.check_runs[].conclusion')"
[[ "$checks" == success ]] || fail "CI has not passed on $commit."

echo "To publish from $commit:"
printf '  %s\n' "${left[@]}"
read -r -p "This cannot be undone. Type 'publish' to go on: " answer
[[ "$answer" == publish ]] || fail "Nothing was published."
if cargo publish --workspace --locked "${exclude[@]}"; then
  echo "All crates are published. Next is the release v${left[0]#* } on GitHub, from $commit."
  exit 0
fi

look
if [[ ${#left[@]} == 0 ]]; then
  echo "cargo failed, but all crates are on crates.io."
  exit 0
fi
echo
echo "Not published yet:"
printf '  %s\n' "${left[@]}"
echo "If crates.io said that there were too many new crates, wait $((${#left[@]} * 10)) minutes for all of these, as it"
echo "takes one every 10 minutes. Otherwise see what cargo said. Then run this again, from this commit."
exit 1
