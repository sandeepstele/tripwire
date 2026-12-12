#!/usr/bin/env bash
# One agent task runs many commands, and the plan calls for one log per task.
# --append is what makes that possible: each command adds its header, events
# and verdict to the same file.
set -euo pipefail

tripwire="$1"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

"$tripwire" run --log "$log" --append --quiet -- /bin/true
"$tripwire" run --log "$log" --append --quiet -- /bin/sh -c "exit 3" || true

headers="$(grep -c '"tripwire"' "$log")"
verdicts="$(grep -c '"verdict"' "$log")"

if [ "$headers" -ne 2 ] || [ "$verdicts" -ne 2 ]; then
  echo "FAIL: expected 2 headers and 2 verdicts, got $headers and $verdicts" >&2
  cat "$log" >&2
  exit 1
fi

# The second command's exit code must survive in its own verdict.
if ! tail -n1 "$log" | grep -q '"exit_code":3'; then
  echo "FAIL: the last verdict does not carry exit_code 3" >&2
  cat "$log" >&2
  exit 1
fi

echo "ok: two runs, one log, $verdicts verdicts"
