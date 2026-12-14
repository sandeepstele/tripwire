"""The NVTX marker has to be invisible when NVTX is absent."""

from __future__ import annotations

import pytest

import tripwire_gpu_mark
from tripwire_gpu_mark import DEFAULT_RANGE, measure, measure_iteration


@pytest.fixture(autouse=True)
def _clear_nvtx_cache():
    # The lookup is cached for the process; tests that replace it must not
    # leak that into their neighbours.
    tripwire_gpu_mark._nvtx.cache_clear()
    yield
    tripwire_gpu_mark._nvtx.cache_clear()


def _recording(monkeypatch):
    pushed: list[str] = []
    popped: list[int] = []
    monkeypatch.setattr(
        tripwire_gpu_mark,
        "_nvtx",
        lambda: (pushed.append, lambda: popped.append(1)),
    )
    return pushed, popped


def test_marking_is_a_noop_without_nvtx(monkeypatch):
    monkeypatch.setattr(tripwire_gpu_mark, "_nvtx", lambda: None)
    with measure():
        pass  # must not raise


def test_pushes_the_default_range(monkeypatch):
    pushed, popped = _recording(monkeypatch)
    with measure():
        pass
    assert pushed == [DEFAULT_RANGE]
    assert popped == [1]


def test_per_iteration_labels_keep_the_prefix(monkeypatch):
    # tripwire-gpu unions ranges labelled `label` or `label` plus a space.
    pushed, _ = _recording(monkeypatch)
    with measure_iteration(3):
        pass
    assert pushed == [f"{DEFAULT_RANGE} iter=3"]
    assert pushed[0].startswith(DEFAULT_RANGE + " ")


def test_range_is_popped_even_when_the_body_raises(monkeypatch):
    # tripwire-gpu discards unterminated ranges, losing the window.
    pushed, popped = _recording(monkeypatch)
    with pytest.raises(RuntimeError):
        with measure():
            raise RuntimeError("benchmark blew up")
    assert pushed == [DEFAULT_RANGE]
    assert popped == [1]


def test_default_range_matches_the_cpp_policy_default():
    # Must match src/gpu/gpu_policy.h.
    header = open("src/gpu/gpu_policy.h", encoding="utf-8").read()
    assert f'measure_range = "{DEFAULT_RANGE}"' in header
