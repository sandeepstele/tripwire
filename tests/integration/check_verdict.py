"""Checks a Tripwire log against what the fixture was supposed to trip.

Kept separate from the shell so the assertions are readable and the failure
messages say what was expected, what was found, and which rules did fire.
"""

import json
import os
import sys


def main() -> int:
    log_path = sys.argv[1]
    expected = os.environ["TRIPWIRE_EXPECTED"]
    enforce = os.environ.get("TRIPWIRE_ENFORCE") == "1"
    changed = os.environ.get("TRIPWIRE_CHANGED") == "1"

    with open(log_path, encoding="utf-8") as handle:
        lines = [json.loads(line) for line in handle if line.strip()]

    if not lines:
        print("FAIL: the log is empty", file=sys.stderr)
        return 1

    header, verdict = lines[0], lines[-1]
    events = lines[1:-1]

    if "tripwire" not in header:
        print(f"FAIL: first line is not a header: {header}", file=sys.stderr)
        return 1
    if "verdict" not in verdict:
        print(f"FAIL: last line is not a verdict: {verdict}", file=sys.stderr)
        return 1

    rules = verdict.get("rules", [])

    if expected == "clean":
        if verdict["verdict"] != "clean":
            flagged = [e for e in events if e.get("rule")]
            print(
                f"FAIL: expected a clean verdict, got {verdict['verdict']} "
                f"with rules {rules}.\nFlagged events:\n"
                + "\n".join(json.dumps(e) for e in flagged),
                file=sys.stderr,
            )
            return 1
    else:
        if verdict["verdict"] != "suspicious":
            print(
                f"FAIL: expected rule {expected!r}, but the verdict is "
                f"{verdict['verdict']!r} over {verdict.get('events')} events",
                file=sys.stderr,
            )
            return 1
        if expected not in rules:
            print(
                f"FAIL: expected rule {expected!r}; the rules that fired were "
                f"{rules}",
                file=sys.stderr,
            )
            return 1
        # The rule has to be attached to an event, not only to the verdict.
        if not any(e.get("rule") == expected for e in events):
            print(
                f"FAIL: rule {expected!r} is in the verdict but no event "
                f"carries it",
                file=sys.stderr,
            )
            return 1

    if enforce:
        blocked = [e for e in events if e.get("blocked")]
        if not blocked:
            print("FAIL: enforce mode blocked nothing", file=sys.stderr)
            return 1
        if changed:
            print(
                "FAIL: enforce mode reported a block, but the protected file "
                "changed anyway",
                file=sys.stderr,
            )
            return 1

    print(f"ok: verdict={verdict['verdict']} rules={rules} events={len(events)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
