#!/usr/bin/env bash
# Gives random input to what reads the network (tests/fuzz). With no arguments it does what CI
# does. `scripts/fuzz.sh --minutes 240` goes on for four hours, and `scripts/fuzz.sh --help` says
# what else there is.
set -euo pipefail
cd "$(dirname "$0")/.."

exec cargo run --quiet --profile fuzz --locked --package lwm2m-fuzz -- "$@"
