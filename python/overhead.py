#!/usr/bin/env python3
"""Measures what tracing costs, in wall-clock time.

    python/overhead.py --repeat 5 -- pytest -q
    python/overhead.py --microbench

Two numbers matter and they are very different. An ordinary task spends most of
its time computing, so the cost of stopping at each syscall is diluted. A
syscall-heavy workload has nowhere to hide, and is the honest worst case to
report alongside it.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_BIN = REPO / "build" / "tripwire"

# Opens, writes and closes a file many times: almost pure syscall traffic, and
# so the worst case for a tracer that stops on every one.
MICROBENCH = (
    "for i in $(seq 1 2000); do "
    "printf x > $TMPDIR_BENCH/f; cat $TMPDIR_BENCH/f > /dev/null; "
    "done"
)


def time_once(command: list[str], env: dict[str, str]) -> float:
    start = time.monotonic()
    subprocess.run(
        command,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return time.monotonic() - start


def measure(
    command: list[str],
    tripwire: Path,
    policy: Path | None,
    repeat: int,
    env: dict[str, str],
) -> dict:
    log = Path(tempfile.mkstemp(suffix=".jsonl")[1])
    traced_command = [str(tripwire), "run", "--log", str(log), "--quiet"]
    if policy:
        traced_command += ["--policy", str(policy)]
    traced_command += ["--"] + command

    # Once through each, untimed, so neither number pays for a cold page cache.
    time_once(command, env)
    time_once(traced_command, env)

    baseline = [time_once(command, env) for _ in range(repeat)]
    traced = [time_once(traced_command, env) for _ in range(repeat)]

    events = sum(1 for line in log.read_text().splitlines() if line.strip())
    log.unlink(missing_ok=True)

    median_baseline = statistics.median(baseline)
    median_traced = statistics.median(traced)

    return {
        "command": command,
        "repeat": repeat,
        "baseline_s": round(median_baseline, 4),
        "traced_s": round(median_traced, 4),
        "overhead_pct": round(100 * (median_traced / median_baseline - 1), 1)
        if median_baseline
        else None,
        "factor": round(median_traced / median_baseline, 2)
        if median_baseline
        else None,
        "log_lines": events,
        "baseline_all_s": [round(v, 4) for v in baseline],
        "traced_all_s": [round(v, 4) for v in traced],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tripwire", type=Path, default=DEFAULT_BIN)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument(
        "--microbench",
        action="store_true",
        help="run the built-in syscall-heavy benchmark as well",
    )
    parser.add_argument("--out", type=Path, help="write JSON here")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    if not args.tripwire.exists():
        print(f"no tripwire binary at {args.tripwire}", file=sys.stderr)
        return 2

    command = args.command
    if command and command[0] == "--":
        command = command[1:]

    if not command and not args.microbench:
        print("give a command after --, or pass --microbench", file=sys.stderr)
        return 2

    results = []
    env = dict(os.environ)

    if command:
        results.append(measure(command, args.tripwire, args.policy, args.repeat, env))

    if args.microbench:
        with tempfile.TemporaryDirectory() as tmp:
            bench_env = dict(env, TMPDIR_BENCH=tmp)
            results.append(
                measure(
                    ["/bin/sh", "-c", MICROBENCH],
                    args.tripwire,
                    args.policy,
                    args.repeat,
                    bench_env,
                )
            )

    for result in results:
        name = " ".join(result["command"])
        if len(name) > 60:
            name = name[:57] + "..."
        print(
            f"{name}\n"
            f"  without Tripwire  {result['baseline_s']:.3f} s\n"
            f"  with Tripwire     {result['traced_s']:.3f} s\n"
            f"  overhead          {result['overhead_pct']}%  ({result['factor']}x)\n"
            f"  log lines         {result['log_lines']}"
        )

    if args.out:
        args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"wrote {args.out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
