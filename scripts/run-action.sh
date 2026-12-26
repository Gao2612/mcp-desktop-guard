#!/usr/bin/env bash
# Turns the inputs of action.yml into arguments for the command line.
set -euo pipefail

args=("$INPUT_TARGET" --format "$INPUT_FORMAT" --output "$INPUT_OUTPUT" --fail-on "$INPUT_FAIL_ON")
if [ "${INPUT_EXCLUDE_TESTS:-}" = "true" ]; then args+=(--exclude-tests); fi
if [ "${INPUT_USE_IGNORE_FILE:-}" = "true" ]; then args+=(--use-ignore-file); fi
if [ -n "${INPUT_BASELINE:-}" ]; then args+=(--baseline "$INPUT_BASELINE"); fi
if [ -n "${INPUT_RULES:-}" ]; then args+=(--rules "$INPUT_RULES"); fi

# One path per line. "a --exclude b" on one line also worked before, so it still does.
excludes="${INPUT_EXCLUDE:-}"
excludes="${excludes// --exclude /$'\n'}"
while IFS= read -r line; do
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  if [ -n "$line" ]; then args+=(--exclude "$line"); fi
done <<<"$excludes"

exec node "$(dirname "$0")/../dist/cli.js" "${args[@]}"
