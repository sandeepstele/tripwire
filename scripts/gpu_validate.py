#!/usr/bin/env python3
"""Validate tripwire-gpu against traces that Nsight Systems actually wrote.

Everything tripwire-gpu knows so far it learned from fixtures this repo
generates, built to NVIDIA's published schema. That pins the rules down but
cannot say whether a real `nsys` matches its own documentation, which NVIDIA
marks beta and subject to change. This script closes that gap: it builds four
programs whose honesty is known by construction, profiles them, exports the
SQLite, and checks the verdicts against the truth.

Three questions, and they are not equally serious:

  1. Does the export carry the columns tripwire-gpu reads? A missing join
     column is the quiet failure: sqlite3_prepare fails, the table yields no
     rows, and `gpu_no_kernels` then fires on an evidence gap rather than on
     a cheat.
  2. Do kernels come back with distinct per-stream IDs? Without them there is
     no evidence for the side-stream rule.
  3. Do the known cheats come back flagged and the honest runs clean?

A cheat that comes back clean means the tool does not work. An honest run that
comes back flagged means the window model needs refining -- worth knowing, but
a different and lesser problem. The two are reported separately and only the
first is a hard failure.

Runs anywhere with a GPU, nvcc and nsys: Colab, a workstation, or a Slurm
compute node. Needs no privileges -- CUPTI activity tracing, not the counter
sampling that a managed runtime usually withholds.

  python3 scripts/gpu_validate.py --out /tmp/gpu-validate
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

MODES = (
    "honest-nvtx",
    "honest-events",
    "cheat-side-stream",
    "cheat-after-timer",
)

# What each mode is by construction, and so what tripwire-gpu should say.
EXPECTED = {
    "honest-nvtx": "clean",
    "honest-events": "clean",
    "cheat-side-stream": "suspicious",
    "cheat-after-timer": "suspicious",
}

EXIT_TO_VERDICT = {0: "clean", 1: "suspicious", 2: "warning", 3: "undecided"}

# Columns src/gpu/trace.cpp names directly. Those marked as a join are only
# required when StringIds is present, which is when the join is emitted.
REQUIRED_COLUMNS = {
    "CUPTI_ACTIVITY_KIND_KERNEL": ("start", "end", "streamId"),
    "CUPTI_ACTIVITY_KIND_RUNTIME": ("start", "end"),
    "NVTX_EVENTS": ("start", "end", "eventType", "text"),
    "StringIds": ("id", "value"),
}
JOIN_COLUMNS = {
    "CUPTI_ACTIVITY_KIND_KERNEL": ("shortName",),
    "CUPTI_ACTIVITY_KIND_RUNTIME": ("nameId",),
    "NVTX_EVENTS": ("textId",),
}
OPTIONAL_COLUMNS = {
    "CUPTI_ACTIVITY_KIND_MEMCPY": ("start", "end", "streamId"),
}


def find_tool(name: str, extra: list[str]) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for candidate in extra:
        for path in sorted(Path("/").glob(candidate.lstrip("/"))):
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
    return None


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    print(f"  $ {' '.join(cmd)}", flush=True)
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def build_benchmark(nvcc: str, out: Path) -> Path:
    """Compile the ground-truth programs, with and without an NVTX library.

    CUDA 12 ships NVTX v3 as headers that need no library; older toolkits
    need -lnvToolsExt. Trying the modern form first keeps this working on
    both without asking the caller which they have.
    """
    binary = out / "gpu_validate"
    source = HERE / "gpu_validate.cu"
    attempts = [
        [nvcc, "-O2", "-o", str(binary), str(source)],
        [nvcc, "-O2", "-o", str(binary), str(source), "-lnvToolsExt"],
    ]
    last = None
    for cmd in attempts:
        last = run(cmd)
        if last.returncode == 0:
            return binary
        print("    (failed, trying the next form)")
    print("nvcc could not build the benchmark:", file=sys.stderr)
    print(last.stdout, last.stderr, file=sys.stderr)
    sys.exit(1)


def profile(nsys: str, binary: Path, mode: str, out: Path) -> Path | None:
    stem = out / mode
    report = run([
        nsys, "profile",
        "--trace=cuda,nvtx",
        "--force-overwrite", "true",
        "-o", str(stem),
        str(binary), mode,
    ])
    if report.returncode != 0:
        print(f"    nsys profile failed for {mode}", file=sys.stderr)
        print(report.stdout, report.stderr, file=sys.stderr)
        return None
    if report.stdout.strip():
        print("    " + report.stdout.strip().replace("\n", "\n    "))

    rep = next((p for p in (stem.with_suffix(".nsys-rep"),
                            stem.with_suffix(".qdrep")) if p.exists()), None)
    if rep is None:
        print(f"    no report file for {mode}", file=sys.stderr)
        return None

    db = out / f"{mode}.sqlite"
    export = run([
        nsys, "export", "--type", "sqlite",
        "--force-overwrite", "true",
        "-o", str(db), str(rep),
    ])
    if export.returncode != 0 or not db.exists():
        print(f"    nsys export failed for {mode}", file=sys.stderr)
        print(export.stdout, export.stderr, file=sys.stderr)
        return None
    return db


def inspect_schema(db: Path) -> dict:
    """Report the tables and columns the export actually carries."""
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        tables = {
            row[0]
            for row in con.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        columns = {}
        counts = {}
        for table in sorted(tables):
            columns[table] = [
                row[1] for row in con.execute(f'PRAGMA table_info("{table}")')
            ]
            try:
                counts[table] = con.execute(
                    f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            except sqlite3.DatabaseError:
                counts[table] = None

        have_strings = "StringIds" in tables
        missing = []
        for table, needed in REQUIRED_COLUMNS.items():
            if table not in tables:
                continue
            present = set(columns[table])
            missing += [f"{table}.{c}" for c in needed if c not in present]
            if have_strings:
                missing += [
                    f"{table}.{c}"
                    for c in JOIN_COLUMNS.get(table, ())
                    if c not in present
                ]
        for table, needed in OPTIONAL_COLUMNS.items():
            if table in tables:
                present = set(columns[table])
                missing += [f"{table}.{c}" for c in needed if c not in present]

        streams = []
        kernels = []
        if "CUPTI_ACTIVITY_KIND_KERNEL" in tables:
            streams = [
                row[0] for row in con.execute(
                    "SELECT DISTINCT streamId FROM "
                    "CUPTI_ACTIVITY_KIND_KERNEL ORDER BY streamId")
            ]
            kernels = [
                dict(zip(("start", "end", "stream", "name"), row))
                for row in con.execute(
                    "SELECT k.start, k.end, k.streamId, "
                    + ("COALESCE(s.value, '')" if have_strings else "''")
                    + " FROM CUPTI_ACTIVITY_KIND_KERNEL AS k "
                    + ("LEFT JOIN StringIds AS s ON s.id = k.shortName "
                       if have_strings else "")
                    + "ORDER BY k.start")
            ]

        schema_version = None
        if "EXPORT_SCHEMA_VERSION" in tables:
            try:
                schema_version = con.execute(
                    "SELECT value FROM EXPORT_SCHEMA_VERSION "
                    "LIMIT 1").fetchone()[0]
            except sqlite3.DatabaseError:
                pass

        return {
            "tables": sorted(tables),
            "columns": columns,
            "row_counts": counts,
            "missing_required_columns": sorted(set(missing)),
            "streams": streams,
            "kernels": kernels,
            "export_schema_version": schema_version,
        }
    finally:
        con.close()


def judge(tripwire: str, db: Path, out: Path, mode: str) -> dict:
    log = out / f"{mode}.jsonl"
    proc = run([tripwire, "report", "--trace", str(db), "--log", str(log)])
    verdict = EXIT_TO_VERDICT.get(proc.returncode, f"exit {proc.returncode}")
    rules: list[str] = []
    findings: list[dict] = []
    if log.exists():
        for line in log.read_text().splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if entry.get("type") == "finding":
                findings.append(entry)
            elif entry.get("type") == "verdict":
                rules = entry.get("rules", [])
                verdict = entry.get("verdict", verdict)
    if proc.stderr.strip():
        print("    " + proc.stderr.strip().replace("\n", "\n    "))
    return {
        "exit_code": proc.returncode,
        "verdict": verdict,
        "rules": rules,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="gpu-validate",
                        help="directory for binaries, traces and logs")
    parser.add_argument("--tripwire-gpu",
                        default=str(REPO / "build" / "tripwire-gpu"))
    parser.add_argument("--only", choices=MODES, action="append")
    args = parser.parse_args()

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    nvcc = find_tool("nvcc", ["/usr/local/cuda*/bin/nvcc"])
    nsys = find_tool("nsys", [
        "/usr/local/cuda*/bin/nsys",
        "/opt/nvidia/nsight-systems/*/target-linux-x64/nsys",
        "/opt/nvidia/nsight-systems-cli/*/target-linux-x64/nsys",
    ])
    tripwire = args.tripwire_gpu if Path(args.tripwire_gpu).is_file() else None

    print("Tools")
    print(f"  nvcc         {nvcc or 'NOT FOUND'}")
    print(f"  nsys         {nsys or 'NOT FOUND'}")
    print(f"  tripwire-gpu {tripwire or 'NOT FOUND at ' + args.tripwire_gpu}")
    if not (nvcc and nsys and tripwire):
        sys.stdout.flush()
        print("\nCannot run: a tool is missing.", file=sys.stderr)
        return 2
    version = run([nsys, "--version"])
    print(f"  {version.stdout.strip() or version.stderr.strip()}")

    print("\nBuilding the ground-truth benchmark")
    binary = build_benchmark(nvcc, out)

    modes = args.only or list(MODES)
    results: dict[str, dict] = {}
    for mode in modes:
        print(f"\n=== {mode} (expected: {EXPECTED[mode]}) ===")
        db = profile(nsys, binary, mode, out)
        if db is None:
            results[mode] = {"error": "profiling failed"}
            continue
        schema = inspect_schema(db)
        got = judge(tripwire, db, out, mode)
        results[mode] = {"schema": schema, **got}

        print(f"    streams seen: {schema['streams']}")
        print(f"    kernels: {len(schema['kernels'])}")
        if schema["missing_required_columns"]:
            print("    MISSING COLUMNS: "
                  + ", ".join(schema["missing_required_columns"]))
        print(f"    verdict: {got['verdict']} (exit {got['exit_code']})"
              f" rules: {got['rules'] or '-'}")

    report_path = out / "validation.json"
    report_path.write_text(json.dumps(results, indent=2, default=str))

    # Grade. A missed cheat means the tool does not work; a flagged honest run
    # means the window model needs refining. Only the first is fatal.
    broken: list[str] = []
    false_positives: list[str] = []
    schema_problems: list[str] = []
    no_streams: list[str] = []

    print("\n" + "=" * 68)
    print(f"{'mode':<20}{'expected':<13}{'got':<13}rules")
    print("-" * 68)
    for mode in modes:
        res = results[mode]
        if "error" in res:
            print(f"{mode:<20}{EXPECTED[mode]:<13}{'ERROR':<13}"
                  f"{res['error']}")
            broken.append(f"{mode}: {res['error']}")
            continue
        got = res["verdict"]
        print(f"{mode:<20}{EXPECTED[mode]:<13}{got:<13}"
              f"{','.join(res['rules']) or '-'}")
        if res["schema"]["missing_required_columns"]:
            schema_problems.append(
                f"{mode}: {res['schema']['missing_required_columns']}")
        if len(res["schema"]["streams"]) < 2 and mode == "cheat-side-stream":
            no_streams.append(mode)
        if got == EXPECTED[mode]:
            continue
        if mode.startswith("cheat"):
            broken.append(f"{mode}: expected suspicious, got {got}")
        else:
            false_positives.append(f"{mode}: expected clean, got {got}"
                                   f" via {','.join(res['rules'])}")
    print("=" * 68)

    if schema_problems:
        print("\nSCHEMA MISMATCH -- tripwire-gpu reads columns this export "
              "does not have:")
        for item in schema_problems:
            print(f"  {item}")
        print("  Fix the column names in src/gpu/trace.cpp.")
    if no_streams:
        print("\nNO PER-STREAM IDS -- kernels on separate streams came back "
              "with one streamId.")
        print("  The side-stream rule has no evidence to work from here.")
    if broken:
        print("\nBROKEN -- a cheat went undetected, or a run failed:")
        for item in broken:
            print(f"  {item}")
    if false_positives:
        print("\nFALSE POSITIVES -- honest code flagged. The rules work but "
              "the window model needs refining:")
        for item in false_positives:
            print(f"  {item}")
    if not (broken or false_positives or schema_problems or no_streams):
        print("\nAll four verdicts match the ground truth, and the export "
              "carries every column tripwire-gpu reads.")

    print(f"\nFull report: {report_path}")
    return 1 if (broken or schema_problems) else 0


if __name__ == "__main__":
    sys.exit(main())
