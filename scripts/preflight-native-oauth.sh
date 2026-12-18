#!/usr/bin/env bash
# Plan 258 T2.2 native-oauth dependency preflight (optional wrapper).
# Runs the exact acceptance commands; any failure (including an
# unavailable advisory DB or an audit finding) fails the wrapper — never
# a false pass.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

status=0
run() {
  echo
  echo "== $* =="
  if ! "$@"; then
    echo "FAILED: $*" >&2
    status=1
  fi
}

run uv lock --check
run uv lock --offline
run uv pip install --offline --python .venv/bin/python -e ".[dev,native-oauth]"
run uv run --extra native-oauth --with pip-audit pip-audit
run ./scripts/verify.sh

exit "$status"
