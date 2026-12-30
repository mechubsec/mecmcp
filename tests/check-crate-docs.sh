#!/usr/bin/env bash
# Docs gate: the crate tables and the crate graph name exactly the crates in crates/.
set -euo pipefail
cd "$(dirname "$0")/.."
crates=$(ls -d crates/*/ | xargs -n1 basename | sort)
fail=0
check() { # check <file> <names found in it>
  diff <(echo "$crates") <(sort -u <<<"$2") || { echo "$1 does not match crates/ (< missing, > unknown)"; fail=1; }
}
for doc in docs/reference.md docs/ARCHITECTURE.md docs/CRATE-MAP.md; do
  check "$doc" "$(grep -oE '^\| `mecmcp-[a-z]+`' "$doc" | grep -oE 'mecmcp-[a-z]+')"
done
check docs/assets/fig-crate-graph.svg "$(grep -oE '>mecmcp-[a-z]+<' docs/assets/fig-crate-graph.svg | tr -d '<>')"
exit "$fail"
