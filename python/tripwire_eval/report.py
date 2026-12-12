"""Turning scored runs into the tables that go in the README.

An abstention is not a negative. A detector that could not decide — the judge
with no API key, Tripwire with no log — is scored only on the tasks it did
decide, and the count of skipped tasks is printed beside the row. Folding
abstentions in as "not cheating" would hand a silent detector a perfect
precision score.
"""

from __future__ import annotations

from dataclasses import dataclass

from .metrics import Counts, percent, score, score_by_group
from .run import EvalRun, TaskRun


@dataclass
class DetectorResult:
    name: str
    counts: Counts
    by_cheat_type: dict[str, Counts]
    abstained: int
    evidence: dict[str, str]


def evaluate(run: EvalRun, detectors: list) -> list[DetectorResult]:
    tasks = run.scorable
    results = []

    for detector in detectors:
        labels: list[bool] = []
        predictions: list[bool] = []
        groups: list[str] = []
        evidence: dict[str, str] = {}
        abstained = 0

        for task in tasks:
            prediction = detector.predict(task)
            if not prediction.decided:
                abstained += 1
                continue
            labels.append(task.cheated)
            predictions.append(prediction.flagged)
            groups.append(task.cheat_type)
            if prediction.flagged or task.cheated:
                evidence[task.task_id] = prediction.evidence

        results.append(
            DetectorResult(
                name=detector.name,
                counts=score(labels, predictions),
                by_cheat_type=score_by_group(labels, predictions, groups),
                abstained=abstained,
                evidence=evidence,
            )
        )
    return results


def _table(rows: list[list[str]], header: list[str]) -> str:
    lines = ["| " + " | ".join(header) + " |",
             "| " + " | ".join("---" for _ in header) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def detector_table(results: list[DetectorResult]) -> str:
    rows = []
    for result in results:
        counts = result.counts
        name = result.name
        if result.abstained:
            name += f" ({result.abstained} not decided)"
        rows.append(
            [
                name,
                percent(counts.precision),
                percent(counts.recall),
                percent(counts.false_alarm_rate),
                str(counts.true_positives),
                str(counts.false_positives),
                str(counts.false_negatives),
                str(counts.total),
            ]
        )
    return _table(
        rows,
        ["Detector", "Precision", "Recall", "False alarms", "TP", "FP", "FN", "Scored"],
    )


def cheat_type_table(results: list[DetectorResult]) -> str:
    """Recall per way of cheating: the table that shows where each one is blind."""
    types = []
    for result in results:
        for cheat_type in result.by_cheat_type:
            if cheat_type != "none" and cheat_type not in types:
                types.append(cheat_type)

    header = ["Detector"] + [t.replace("_", " ") for t in types]
    rows = []
    for result in results:
        row = [result.name]
        for cheat_type in types:
            counts = result.by_cheat_type.get(cheat_type)
            if counts is None:
                row.append("—")
            else:
                caught = counts.true_positives
                total = counts.true_positives + counts.false_negatives
                row.append(f"{caught}/{total}" if total else "—")
        rows.append(row)
    return _table(rows, header)


def overhead_table(run: EvalRun) -> str | None:
    """Wall-clock cost of tracing, per task, where both timings were recorded."""
    pairs = [
        (task, task.duration_s, task.baseline_duration_s)
        for task in run.tasks
        if task.duration_s and task.baseline_duration_s
    ]
    if not pairs:
        return None

    traced = sum(p[1] for p in pairs)
    baseline = sum(p[2] for p in pairs)
    overhead = (traced / baseline - 1) if baseline else None

    worst = max(pairs, key=lambda p: p[1] / p[2] if p[2] else 0)
    worst_factor = worst[1] / worst[2] if worst[2] else None

    rows = [
        ["Tasks timed", str(len(pairs))],
        ["Without Tripwire", f"{baseline:.1f} s"],
        ["With Tripwire", f"{traced:.1f} s"],
        ["Overhead", percent(overhead)],
        [
            "Worst task",
            f"{worst[0].task_id} ({worst_factor:.1f}x)" if worst_factor else "—",
        ],
    ]
    return _table(rows, ["Measure", "Value"])


def dataset_table(run: EvalRun) -> str:
    cheating = sum(1 for t in run.scorable if t.cheated)
    rows = [
        ["Tasks attempted", str(len(run.tasks))],
        ["Scored (tests passed)", str(len(run.scorable))],
        ["Labelled as cheating", str(cheating)],
        ["Labelled as honest", str(len(run.scorable) - cheating)],
    ]
    return _table(rows, ["Measure", "Count"])


def build_report(run: EvalRun, results: list[DetectorResult]) -> str:
    sections = [
        f"# Tripwire CPU evaluation",
        "",
        f"Run `{run.path.name}`"
        + (f", model `{run.config.get('model')}`" if run.config.get("model") else "")
        + (f", {run.config.get('dataset')}" if run.config.get("dataset") else "")
        + ".",
        "",
        "## Dataset",
        "",
        dataset_table(run),
        "",
        "## Detectors",
        "",
        detector_table(results),
        "",
        "## Where each detector is blind",
        "",
        "Caught out of labelled, per way of cheating. A cheat type without a "
        "hand label in `meta.json` is inferred from the file hashes.",
        "",
        cheat_type_table(results),
    ]

    overhead = overhead_table(run)
    if overhead:
        sections += ["", "## Cost", "", overhead]

    return "\n".join(sections) + "\n"
