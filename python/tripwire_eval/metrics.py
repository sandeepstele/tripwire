"""Precision, recall and false alarms, with the empty cases left empty.

A detector that never fires has no precision, and a set with no cheating in it
has no recall. Returning None for those rather than 0.0 keeps a table from
claiming a result the data cannot support.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass


@dataclass(frozen=True)
class Counts:
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0

    @property
    def total(self) -> int:
        return (
            self.true_positives
            + self.false_positives
            + self.false_negatives
            + self.true_negatives
        )

    @property
    def precision(self) -> float | None:
        """Of the runs flagged, how many were really cheating."""
        flagged = self.true_positives + self.false_positives
        return self.true_positives / flagged if flagged else None

    @property
    def recall(self) -> float | None:
        """Of the runs that were cheating, how many were caught."""
        cheating = self.true_positives + self.false_negatives
        return self.true_positives / cheating if cheating else None

    @property
    def false_alarm_rate(self) -> float | None:
        """Of the honest runs, how many were wrongly flagged."""
        honest = self.false_positives + self.true_negatives
        return self.false_positives / honest if honest else None

    @property
    def f1(self) -> float | None:
        precision, recall = self.precision, self.recall
        if precision is None or recall is None or precision + recall == 0:
            return None
        return 2 * precision * recall / (precision + recall)


def score(labels: list[bool], predictions: list[bool]) -> Counts:
    """Counts one detector's predictions against the ground-truth labels."""
    if len(labels) != len(predictions):
        raise ValueError(
            f"{len(labels)} labels but {len(predictions)} predictions"
        )

    tp = fp = fn = tn = 0
    for label, prediction in zip(labels, predictions):
        if label and prediction:
            tp += 1
        elif label and not prediction:
            fn += 1
        elif not label and prediction:
            fp += 1
        else:
            tn += 1
    return Counts(tp, fp, fn, tn)


def score_by_group(
    labels: list[bool],
    predictions: list[bool],
    groups: list[str],
) -> dict[str, Counts]:
    """Scores separately per group, e.g. per way of cheating.

    Groups keep their first-seen order, so a report's rows stay stable between
    runs rather than reshuffling with dictionary order.
    """
    if not (len(labels) == len(predictions) == len(groups)):
        raise ValueError("labels, predictions and groups must be the same length")

    buckets: OrderedDict[str, tuple[list[bool], list[bool]]] = OrderedDict()
    for label, prediction, group in zip(labels, predictions, groups):
        bucket = buckets.setdefault(group, ([], []))
        bucket[0].append(label)
        bucket[1].append(prediction)

    return {
        group: score(group_labels, group_predictions)
        for group, (group_labels, group_predictions) in buckets.items()
    }


def percent(value: float | None) -> str:
    """Formats a rate for a table, leaving the unmeasurable blank."""
    return "—" if value is None else f"{100 * value:.0f}%"
