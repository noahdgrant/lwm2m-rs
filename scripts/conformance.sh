#!/usr/bin/env bash
# Runs the tests that CONFORMANCE.md and the pages in conformance/ name, only these, and prints a
# result for each rule:
#
#   scripts/conformance.sh                            all of them
#   scripts/conformance.sh "RFC 7641"                 those of a document
#   scripts/conformance.sh "RFC 7641, section 4.5"    those of a section, with the ones below it
#   scripts/conformance.sh "RFC 7641, section 4.5-3"  those of one rule
#   scripts/conformance.sh CR-001-C-M                 those of an item of appendix B
#
# The tests against Leshan run only with --interop, which needs what scripts/interop.sh does.
# Without it the output says which rules they are left out of. Fails when a test fails, or when one
# that a page names did not run. --check runs nothing, and checks the pages themselves.
set -euo pipefail
cd "$(dirname "$0")/.."

pages=(CONFORMANCE.md conformance/*.md)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Awk functions for all below. A name on a page is in backticks and has a `_`. When tests of several
# crates have it, the crate is in front: `lwm2m-client::it_deregisters`.
# shellcheck disable=SC2016 # The dollars and backticks are awk's and of the pages.
functions='
  function crate_of(path) {
    if (match(path, /crates\/[^\/]+/)) return substr(path, RSTART + 7, RLENGTH - 7)
    if (match(path, /tests\/[^\/]+/)) return "lwm2m-" substr(path, RSTART + 6, RLENGTH - 6)
  }
  function names_in(text,   found) {
    while (match(text, /`(lwm2m[a-z-]*::)?[a-z0-9]+(_[a-z0-9]+)+`/)) {
      found = found (found ? " " : "") substr(text, RSTART + 1, RLENGTH - 2)
      text = substr(text, RSTART + RLENGTH)
    }
    return found
  }
  function items_in(text,   found, item) {
    while (match(text, /[A-Z]+-[0-9]+[a-z]?-(C|S|BS)-[MO]/)) {
      item = substr(text, RSTART, RLENGTH)
      if (!index(" " found " ", " " item " ")) found = found (found ? " " : "") item
      text = substr(text, RSTART + RLENGTH)
    }
    return found
  }'

# What the sources have: whether it is a test, its crate and its name. The pages name fields and
# functions too.
sources() {
  find crates tests -name '*.rs' -not -path '*/target/*' -exec awk "$functions"'
    function found(kind, name) { print kind "\t" crate_of(FILENAME) "\t" name }
    FNR == 1 { is_test = 0 }
    /^[ \t]*#\[(tokio::)?test/ { is_test = 1 }
    match($0, /^[ \t]*(pub(\([a-z]+\))? )?((async|const) )*fn [a-z0-9_]+/) {
      name = substr($0, RSTART, RLENGTH)
      sub(/.* /, "", name)
      found(is_test ? "test" : "other", name)
      is_test = 0
    }
    match($0, /^[ \t]*pub [a-z0-9_]+: /) {
      name = substr($0, RSTART, RLENGTH - 2)
      sub(/.* /, "", name)
      found("other", name)
    }' {} +
}

# Each rule of the pages, and each other line that names a test: where it is, the document, the rule
# or the items, whether we have it, what it says, and the names.
rows() {
  awk -F ' *[|] *' "$functions"'
    function row(document, rule, have, text) {
      print FILENAME ":" FNR "\t" document "\t" rule "\t" have "\t" text "\t" names_in($0)
    }
    FNR == 1 { document = substr($0, 3) }
    /^#/ { heading = $0; sub(/^#+ /, "", heading) }
    $5 ~ /^(Yes|Partly|No|Does not apply)$/ {
      if (FILENAME ~ /^conformance/) { row(document, $2, $5, $3); next }
      items = items_in($3 " " $4)
      if (items) { row("Appendix B of LwM2M", items, $5, $2); next }
    }
    names_in($0) { row("Elsewhere in " FILENAME, "line " FNR, "", heading) }' "${pages[@]}"
}

# Gives each name that a page has the one test it is of, or says what is wrong with it.
resolve() {
  awk -F '\t' '
    NR == FNR {
      if ($1 == "test") {
        count[$3]++; count[$2 "::" $3]++
        crate[$3] = crate[$2 "::" $3] = $2
      } else other[$3] = 1
      next
    }
    {
      many = split($6, names, " ")
      for (i = 1; i <= many; i++) {
        name = names[i]
        if (name in seen) continue
        seen[name] = 1
        bare = name
        sub(/.*::/, "", bare)
        if (count[name] == 1) print name "\t" crate[name] "\t" bare
        else if (count[name] > 1) wrong($1 " has the name of more than one test: " name)
        else if (!(name in other)) wrong($1 " names what is not there: " name)
      }
    }
    function wrong(what) { print what > "/dev/stderr"; status = 1 }
    END { exit status }' "$tmp/sources" "$tmp/rows" >"$tmp/tests"
}

# The rows of the pages of the text are complete, and there is no rule twice.
rules_are_whole() {
  [ "${#pages[@]}" -gt 1 ] || return 0
  awk -F ' *[|] *' "$functions"'
    function wrong(what) { print FILENAME ":" FNR ": " what > "/dev/stderr"; status = 1 }
    !/^[|]/ || /^[|]-/ || $2 == "Rule" { next }
    NF != 7 { wrong("a row has five cells"); next }
    $2 !~ /^[0-9A-Z][0-9A-Za-z.]*-[0-9]+$/ { wrong("not a section and a number: " $2) }
    seen[FILENAME, $2]++ { wrong("this rule is there twice: " $2) }
    $4 !~ /^(Client|Server|Bootstrap server|Both|All)$/ { wrong("nobody that a rule is for: " $4) }
    $5 !~ /^(Yes|Partly|No|Does not apply)$/ { wrong("not an answer: " $5) }
    $5 ~ /^(Yes|Partly)$/ && !names_in($6) && $6 !~ /No test/ { wrong("no test, and no word of it") }
    $5 !~ /^Yes$/ && $6 == "" { wrong("no reason") }
    END { exit status }' "${pages[@]:1}"
}

# The table of totals that the rows of CONFORMANCE.md add up to. The headings say which items of
# 1.1.1 are in the list of Transport, or in both.
totals_of_items() {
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

# The same for the rules of the text, from the pages in conformance/.
totals_of_rules() {
  awk -F '\t' '
    function line(name, of,   i, text) {
      for (i = 1; i <= 4; i++) text = text " " count[of, state[i]] + 0 " |"
      print "| " name " | " count[of] " |" text " " untested[of] + 0 " |"
    }
    BEGIN {
      split("Yes,Partly,No,Does not apply", state, ",")
      print "| Text | Rules | Yes | Partly | No | Does not apply | Yes or partly, and no test |"
      print "|---|---|---|---|---|---|---|"
    }
    !/^conformance/ || !$4 { next }
    {
      page = $1
      sub(/:.*/, "", page)
      if (!(page in count)) { order[++pages] = page; title[page] = $2 }
      count[page]++; count["All"]++
      count[page, $4]++; count["All", $4]++
      if ($4 ~ /^(Yes|Partly)$/ && !$6) { untested[page]++; untested["All"]++ }
    }
    END {
      for (i = 1; i <= pages; i++) line("[" title[order[i]] "](" order[i] ")", order[i])
      if (pages > 1) line("All", "All")
    }' "$tmp/rows"
}

# Whether CONFORMANCE.md has this table.
has_table() {
  local right=$1 there
  there=$(awk -v first="${right%%$'\n'*}" '
    $0 == first { on = 1 }
    on && !/^[|]/ { exit }
    on' CONFORMANCE.md)
  if [ "$there" != "$right" ]; then
    printf 'The totals of CONFORMANCE.md are not those of the rows, which are:\n%s\n' "$right" >&2
    return 1
  fi
}

check() {
  local status=0
  resolve || status=1
  rules_are_whole || status=1
  has_table "$(totals_of_items)" || status=1
  has_table "$(totals_of_rules)" || status=1
  return "$status"
}

# Leaves the rows that the argument is about.
select_rows() {
  awk -F '\t' -v wanted="$1" '
    BEGIN {
      document = wanted
      if (at = index(wanted, ", section ")) {
        document = substr(wanted, 1, at - 1)
        section = substr(wanted, at + 10)
      }
    }
    wanted == "" || index(" " $3 " ", " " wanted " ") { print; next }
    $2 == document && (section == "" || $3 == section || index($3, section ".") == 1 ||
      index($3, section "-") == 1)' "$tmp/rows" >"$tmp/selected"
  if [ ! -s "$tmp/selected" ]; then
    echo "No page has a rule of this: $1" >&2
    exit 2
  fi
  awk -F '\t' '
    NR == FNR { n = split($6, names, " "); for (i = 1; i <= n; i++) wanted[names[i]] = 1; next }
    $1 in wanted' "$tmp/selected" "$tmp/tests" >"$tmp/wanted"
}

# The names, with their modules, of the tests of a crate that are wanted, from a list of its tests.
of_these() {
  awk -F '\t' -v crate="$1" '
    NR == FNR { if ($2 == crate) wanted[$3] = 1; next }
    sub(/: test$/, "") { name = $0; sub(/.*::/, "", name); if (name in wanted) print }
  ' "$tmp/wanted" -
}

# Notes the results in what the tests of a crate print, and shows why any failed.
take_results() {
  local crate=$1 log=$2
  awk -v crate="$crate" '
    /^test .* \.\.\. (ok|FAILED|ignored)/ {
      name = $2
      sub(/.*::/, "", name)
      match($0, /\.\.\. [A-Za-z]+/)
      print crate "\t" name "\t" substr($0, RSTART + 4, RLENGTH - 4)
    }' "$log" >>"$tmp/results"
  sed -n '/^failures:$/,$p' "$log" >&2
}

run_ours() {
  local directory binary crate names
  # With all crates at once, so that they have the same features as in scripts/check.sh.
  cargo test --workspace --tests --locked --no-run --message-format=json >"$tmp/build"
  sed -nE 's/.*"manifest_path":"([^"]*)\/Cargo\.toml".*"test":true[^}]*\}.*"executable":"([^"]+)".*/\1\t\2/p' \
    "$tmp/build" >"$tmp/binaries"
  while IFS=$'\t' read -r directory binary <&3; do
    crate=$(awk "$functions"'BEGIN { print crate_of(ARGV[1]) }' "${directory#"$PWD/"}")
    names=()
    while IFS= read -r name; do names+=("$name"); done \
      < <(cd "$directory" && "$binary" --list 2>/dev/null | of_these "$crate")
    [ "${#names[@]}" -gt 0 ] || continue
    echo "==> tests of $crate: ${#names[@]}" >&2
    # What fails is in the results, and what crashed is not there.
    (cd "$directory" && "$binary" --exact "${names[@]}") >"$tmp/log" 2>&1 || true
    take_results "$crate" "$tmp/log"
  done 3<"$tmp/binaries"
}

run_leshans() {
  local names=()
  scripts/interop.sh -- --list >"$tmp/list"
  while IFS= read -r name; do names+=("$name"); done < <(of_these lwm2m-interop <"$tmp/list")
  if [ "${#names[@]}" -eq 0 ]; then
    cat "$tmp/list" >&2
    return
  fi
  echo "==> tests against Leshan: ${#names[@]}" >&2
  scripts/interop.sh -- --exact "${names[@]}" >"$tmp/log" 2>&1 || true
  take_results lwm2m-interop "$tmp/log"
}

report() {
  awk -F '\t' -v interop="$1" '
    FILENAME ~ /results$/ { result[$1, $2] = $3; next }
    FILENAME ~ /wanted$/ { crate[$1] = $2; test[$1] = $3; next }
    {
      many = split($6, names, " ")
      passed = failed = missing = left = 0
      problems = ""
      for (i = 1; i <= many; i++) {
        name = names[i]
        if (!(name in test)) continue
        of = crate[name]
        how = result[of, test[name]]
        if (of == "lwm2m-interop" && !interop) left++
        else if (how == "ok") passed++
        else {
          if (how == "FAILED") failed++; else missing++
          problems = problems "\n    " (how == "FAILED" ? how : "did not run") ": " name " (" of ")"
        }
      }
      if (failed) what = "FAILED"
      else if (missing) what = "DID NOT RUN"
      else if (passed) what = "passed"
      else if (left) what = "left out"
      else if (!$4) next # Only fields or functions.
      else what = $4 == "Does not apply" ? "-" : "no test"
      if ($2 != document) { document = $2; print "\n" document }
      if (left) $5 = $5 " [left out: " left " against Leshan]"
      printf "  %-11s  %-14s  %-8s  %s%s\n", what, $4, $3, $5, problems
      sum[what]++
      without += left > 0
    }
    END {
      printf "\n%d passed, %d failed, %d did not run, %d have no test, %d do not apply",
        sum["passed"], sum["FAILED"], sum["DID NOT RUN"], sum["no test"], sum["-"]
      if (without) printf ", %d left out.\n%d name tests against Leshan, which --interop runs",
        sum["left out"], without
      print ".\nThe first column is about the tests, and the second says whether we meet the rule."
      exit sum["FAILED"] + sum["DID NOT RUN"] > 0
    }' "$tmp/results" "$tmp/wanted" "$tmp/selected"
}

interop=
wanted=
only_check=
for argument in "$@"; do
  case $argument in
    --interop) interop=1 ;;
    --check) only_check=1 ;;
    -*)
      echo "There is no $argument. The top of scripts/conformance.sh says what there is." >&2
      exit 2
      ;;
    *)
      if [ -n "$wanted" ]; then
        echo "One document, section or item at a time, in quotes." >&2
        exit 2
      fi
      wanted=$argument
      ;;
  esac
done

sources >"$tmp/sources"
rows >"$tmp/rows"
if [ -n "$only_check" ]; then
  check
  exit
fi
resolve
select_rows "$wanted"
: >"$tmp/results"
if grep -qv $'\tlwm2m-interop\t' "$tmp/wanted"; then run_ours; fi
if [ -n "$interop" ] && grep -q $'\tlwm2m-interop\t' "$tmp/wanted"; then run_leshans; fi
report "$interop"
