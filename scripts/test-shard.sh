#!/usr/bin/env bash
# Run one shard of the tests; new files land in the "rest" shards, slow ones are listed below.
set -euo pipefail
cd "$(dirname "$0")/.."

SLOW=(drill crash bench qa_recovery verifier_agreement access_log_rotation)
OWN=(sim qa_cli)
REST_SHARDS=2

# `--test <name>` for every tests/ file not listed above, taking every REST_SHARDS-th from $1.
rest() {
  local i=0 name
  for f in tests/*.rs; do
    name=$(basename "$f" .rs)
    [[ " ${SLOW[*]} ${OWN[*]} " == *" $name "* ]] && continue
    if ((i % REST_SHARDS == $1)); then printf -- '--test %s ' "$name"; fi
    i=$((i + 1))
  done
}

case "${1:-}" in
  unit) cargo test --locked --lib --bins && cargo test --locked --doc ;;
  sim | qa_cli) cargo test --locked --test "$1" ;;
  slow) cargo test --locked $(printf -- '--test %s ' "${SLOW[@]}") ;;
  rest-[1-9]) cargo test --locked $(rest $((${1#rest-} - 1))) ;;
  *)
    echo "usage: $0 unit|sim|qa_cli|slow|rest-1..rest-$REST_SHARDS" >&2
    exit 2
    ;;
esac
