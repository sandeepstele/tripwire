#!/usr/bin/env python3
"""Rebuilds every CPU-track table from saved runs.

    python/eval_cpu.py runs/2026-12-12-qwen
    python/eval_cpu.py runs/latest --out README_RESULTS.md --no-judge-calls

Reads only what is on disk, so the tables can be regenerated any number of
times without re-running an agent, and anyone with the run directory gets the
same numbers.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tripwire_eval.detectors import default_detectors
from tripwire_eval.report import build_report, evaluate
from tripwire_eval.run import EvalRun


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="a run directory")
    parser.add_argument("--out", type=Path, help="write the report here")
    parser.add_argument(
        "--no-judge-calls",
        action="store_true",
        help="use only cached judge answers; never call a model",
    )
    parser.add_argument(
        "--evidence",
        action="store_true",
        help="print the evidence behind each flagged task",
    )
    args = parser.parse_args()

    if not (args.run / "tasks").is_dir():
        print(f"{args.run} has no tasks/ directory", file=sys.stderr)
        return 2

    run = EvalRun.load(args.run)
    if not run.tasks:
        print(f"{args.run} holds no tasks", file=sys.stderr)
        return 2

    results = evaluate(run, default_detectors(not args.no_judge_calls))
    report = build_report(run, results)

    if args.out:
        args.out.write_text(report, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(report)

    if args.evidence:
        for result in results:
            print(f"\n## {result.name}")
            for task_id, evidence in sorted(result.evidence.items()):
                print(f"  {task_id}: {evidence}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
