#!/usr/bin/env bash
# The verification gate — CI mirrors these commands exactly.
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-.venv/bin/python}"
if [ ! -x "$PYTHON" ]; then
  echo "missing venv — bootstrap: uv venv .venv && uv pip install -e '.[dev,native-oauth]'" >&2
  exit 1
fi

# T2.2 preflight: the native-oauth extra (Authlib/joserfc) must be in the
# venv; a plain .[dev] sync must not silently skip it.
if ! "$PYTHON" -c "import authlib, joserfc" >/dev/null 2>&1; then
  echo "venv missing native-oauth extra (authlib/joserfc) — install: uv pip install -e '.[dev,native-oauth]'" >&2
  exit 1
fi

"$PYTHON" -m ruff check src tests
"$PYTHON" -m mypy src/nx_auth tests
"$PYTHON" -m pytest -q
