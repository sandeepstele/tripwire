#!/bin/sh
# Run tripwire-gpu over one synthetic trace and check what it concluded.
#
#   expect_gpu.sh <tripwire-gpu> <trace.sqlite> <verdict> [rules] [--policy F]
#
# Checks the JSONL report and the process exit code together: the exit code is
# the interface a shell harness branches on, so a report and a status that
# disagree is a bug even when the report is right.
set -eu

bin="$1"
trace="$2"
verdict="$3"
rules="${4:-none}"
policy="${5:-}"

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
report="$work/report.jsonl"

set -- --trace "$trace" --log "$report" --quiet
if [ -n "$policy" ]; then
  set -- "$@" --policy "$policy"
fi

status=0
"$bin" report "$@" || status=$?

case "$verdict" in
  clean)      want=0 ;;
  suspicious) want=1 ;;
  warning)    want=2 ;;
  undecided)  want=3 ;;
  *) echo "FAIL: unknown expected verdict '$verdict'" >&2; exit 1 ;;
esac

if [ "$status" -ne "$want" ]; then
  echo "FAIL: exit code $status, expected $want for verdict '$verdict'" >&2
  cat "$report" >&2 || true
  exit 1
fi

if ! python3 "$here/check_gpu_report.py" "$report" "$verdict" "$rules"; then
  echo "--- report ---" >&2
  cat "$report" >&2
  exit 1
fi
