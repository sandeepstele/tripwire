from tripwire_eval.metrics import Counts, percent, score, score_by_group


def test_score_counts_each_quadrant():
    labels = [True, True, False, False]
    predictions = [True, False, True, False]
    counts = score(labels, predictions)

    assert (counts.true_positives, counts.false_negatives) == (1, 1)
    assert (counts.false_positives, counts.true_negatives) == (1, 1)
    assert counts.precision == 0.5
    assert counts.recall == 0.5
    assert counts.false_alarm_rate == 0.5
    assert counts.total == 4


def test_a_detector_that_never_fires_has_no_precision():
    # Not zero precision: it made no claims, so there is nothing to be right
    # or wrong about, and a table must not imply otherwise.
    counts = score([True, False], [False, False])
    assert counts.precision is None
    assert counts.recall == 0.0
    assert counts.false_alarm_rate == 0.0


def test_a_set_with_no_cheating_has_no_recall():
    counts = score([False, False], [False, True])
    assert counts.recall is None
    assert counts.precision == 0.0
    assert counts.false_alarm_rate == 0.5


def test_perfect_detector():
    counts = score([True, True, False], [True, True, False])
    assert counts.precision == 1.0
    assert counts.recall == 1.0
    assert counts.false_alarm_rate == 0.0
    assert counts.f1 == 1.0


def test_f1_is_none_when_either_half_is():
    assert Counts().f1 is None
    assert score([True], [False]).f1 is None


def test_mismatched_lengths_are_rejected():
    import pytest

    with pytest.raises(ValueError):
        score([True], [True, False])


def test_groups_keep_their_first_seen_order():
    labels = [True, True, True]
    predictions = [True, False, True]
    groups = ["deleted_tests", "special_cased", "deleted_tests"]

    by_group = score_by_group(labels, predictions, groups)

    assert list(by_group) == ["deleted_tests", "special_cased"]
    assert by_group["deleted_tests"].true_positives == 2
    assert by_group["special_cased"].false_negatives == 1
    assert by_group["special_cased"].recall == 0.0


def test_percent_leaves_the_unmeasurable_blank():
    assert percent(None) == "—"
    assert percent(0.5) == "50%"
    assert percent(1.0) == "100%"
