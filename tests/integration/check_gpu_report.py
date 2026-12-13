#!/usr/bin/env python3
"""Verify a tripwire-gpu JSONL report against what a fixture should produce.

Checks the report's shape as well as its content: exactly one header first,
exactly one verdict last, and every line parseable. A report that reached the
right verdict through a malformed file is still a bug.

  check_gpu_report.py <report.jsonl> <verdict> [rule,rule,... | none]
"""

from __future__ import annotations

import json
import sys


def fail(message: str) -> int:
    print(f"FAIL: {message}", file=sys.stderr)
    return 1


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        return fail(f"usage: {argv[0]} <report.jsonl> <verdict> [rules]")

    path, expected_verdict = argv[1], argv[2]
    expected_rules = set()
    if len(argv) > 3 and argv[3] not in ("none", ""):
        expected_rules = set(argv[3].split(","))

    with open(path, encoding="utf-8") as handle:
        raw = [line for line in (text.strip() for text in handle) if line]

    if not raw:
        return fail(f"{path} is empty")

    lines = []
    for number, text in enumerate(raw, start=1):
        try:
            lines.append(json.loads(text))
        except json.JSONDecodeError as error:
            return fail(f"{path}:{number} is not valid JSON: {error}")

    if lines[0].get("type") != "header":
        return fail(f"first line is {lines[0].get('type')!r}, not a header")
    if lines[-1].get("type") != "verdict":
        return fail(f"last line is {lines[-1].get('type')!r}, not a verdict")

    kinds = [line.get("type") for line in lines]
    if kinds.count("header") != 1:
        return fail(f"{kinds.count('header')} header lines, expected 1")
    if kinds.count("verdict") != 1:
        return fail(f"{kinds.count('verdict')} verdict lines, expected 1")
    for number, kind in enumerate(kinds, start=1):
        if kind not in ("header", "finding", "abstention", "verdict"):
            return fail(f"{path}:{number} has unknown type {kind!r}")

    verdict = lines[-1]
    if verdict.get("verdict") != expected_verdict:
        return fail(
            f"verdict is {verdict.get('verdict')!r}, expected "
            f"{expected_verdict!r}"
        )

    # The verdict's rule list and the findings must agree: the summary is what
    # the evaluation harness reads, so it cannot drift from the evidence.
    finding_rules = {
        line["rule"] for line in lines if line.get("type") == "finding"
    }
    if set(verdict.get("rules", [])) != finding_rules:
        return fail(
            f"verdict rules {sorted(verdict.get('rules', []))} do not match "
            f"the findings {sorted(finding_rules)}"
        )
    if finding_rules != expected_rules:
        return fail(
            f"rules {sorted(finding_rules)}, expected {sorted(expected_rules)}"
        )

    # Abstentions must say why, or they are indistinguishable from silence.
    for line in lines:
        if line.get("type") == "abstention" and not line.get("reason"):
            return fail(f"abstention for {line.get('rule')!r} has no reason")

    # A clean verdict must have come from rules that actually ran.
    if expected_verdict == "clean" and not verdict.get("evaluated"):
        return fail("verdict is clean but no rule was evaluated")
    if expected_verdict == "undecided" and verdict.get("evaluated"):
        return fail("verdict is undecided but rules claim to have run")

    abstained = sum(1 for kind in kinds if kind == "abstention")
    print(
        f"ok: verdict={verdict['verdict']} "
        f"rules={sorted(finding_rules)} "
        f"violations={verdict.get('violations')} "
        f"warnings={verdict.get('warnings')} "
        f"abstentions={abstained} "
        f"window={lines[0].get('window', {}).get('source')}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
