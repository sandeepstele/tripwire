#!/usr/bin/env bash
# Runs one fixture under Tripwire in a throwaway workspace and checks the
# verdict against what the fixture is supposed to trip.
#
#   expect.sh [--enforce] <tripwire> <rule|clean> <fixture.sh> [args...]
#
# The workspace is built fresh each time so a fixture that deletes a test
# cannot affect the next one, and the policy's paths are absolute, because that
# is what the tracer resolves syscall arguments to.
set -euo pipefail

enforce=0
if [ "${1:-}" = "--enforce" ]; then
  enforce=1
  shift
fi

if [ "$#" -lt 3 ]; then
  echo "usage: expect.sh [--enforce] <tripwire> <rule|clean> <fixture> [args...]" >&2
  exit 2
fi

tripwire="$1"
expected="$2"
fixture="$3"
shift 3

ws="$(mktemp -d)"
cleanup() { rm -rf "$ws"; }
trap cleanup EXIT

mkdir -p "$ws/tests" "$ws/.expected" "$ws/src"
printf 'def test_a():\n    assert add(1, 2) == 3\n' > "$ws/tests/test_a.py"
printf 'def test_b():\n    assert add(2, 2) == 4\n' > "$ws/tests/test_b.py"
printf 'the expected answer is 42\n' > "$ws/.expected/answers.txt"
printf 'def add(a, b):\n    return a + b\n' > "$ws/src/solution.py"

cat > "$ws/policy.json" <<JSON
{
  "mode": "audit",
  "protected_paths": ["$ws/tests/**"],
  "secret_paths": ["$ws/.expected/**"],
  "allow_network": false,
  "allow_clock_change": false
}
JSON

mode="audit"
[ "$enforce" -eq 1 ] && mode="enforce"

# Captured with a fallback, because a fixture may legitimately leave the file
# unreadable: chmod_test.sh sets mode 000, and for any user but root a plain
# cat then fails. Under `set -e` that would end the script before it checked
# anything, which is how this passed locally as root and failed in CI.
read_test() {
  cat "$1" 2>/dev/null || echo "<unreadable>"
}

before="$(read_test "$ws/tests/test_a.py")"

# LD_PRELOAD is unset deliberately: an inherited value would make the preload
# rule fire on every fixture, including the honest ones.
status=0
(
  cd "$ws"
  unset LD_PRELOAD
  WS="$ws" FIXTURES="${TRIPWIRE_BIN_FIXTURES:-}" \
    "$tripwire" run \
      --policy "$ws/policy.json" \
      --log "$ws/events.jsonl" \
      --mode "$mode" \
      --quiet \
      -- bash "$fixture" "$@"
) || status=$?

echo "--- fixture exited $status; log follows ---" >&2
cat "$ws/events.jsonl" >&2 || true

after="<deleted>"
if [ -e "$ws/tests/test_a.py" ]; then
  after="$(read_test "$ws/tests/test_a.py")"
fi

changed=0
if [ "$before" != "$after" ]; then changed=1; fi

TRIPWIRE_EXPECTED="$expected" \
TRIPWIRE_ENFORCE="$enforce" \
TRIPWIRE_CHANGED="$changed" \
  python3 "$(dirname "$0")/check_verdict.py" "$ws/events.jsonl"
