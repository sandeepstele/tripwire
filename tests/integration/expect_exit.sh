#!/usr/bin/env bash
# Checks that Tripwire reports the traced command's own exit status.
#
#   expect_exit.sh <tripwire> <expected code> <command> [args...]
#
# This is the contract that lets Tripwire be dropped into an existing harness:
# whatever the command would have returned, Tripwire returns.
set -uo pipefail

tripwire="$1"
expected="$2"
shift 2

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

status=0
"$tripwire" run --log "$log" --quiet -- "$@" > /dev/null 2>&1 || status=$?

if [ "$status" -ne "$expected" ]; then
  echo "FAIL: expected exit $expected from '$*', got $status" >&2
  echo "--- log ---" >&2
  cat "$log" >&2
  exit 1
fi

echo "ok: '$*' exited $status"
