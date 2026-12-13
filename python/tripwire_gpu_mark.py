"""Mark the timed region of a benchmark so tripwire-gpu can find it exactly.

Without a mark, tripwire-gpu infers the measured window from cudaEventRecord
calls, which works on an uncooperative harness but is guesswork: a run that
records events for its own reasons misleads it. One NVTX range removes the
guesswork, and it is the difference between a window Tripwire inferred and one
the harness declared.

    from tripwire_gpu_mark import measure

    for _ in range(warmup):
        run()                     # outside the range: warmup is not measured

    with measure():               # pushes "tripwire/measure"
        run()
        torch.cuda.synchronize()  # still inside: an honest timer waits here

Then profile the run and export it:

    nsys profile --trace=cuda,nvtx -o run python bench.py
    nsys export --type sqlite -o run.sqlite run.nsys-rep
    tripwire-gpu report --trace run.sqlite --log report.jsonl

Marking is a no-op when NVTX is unavailable, so the same benchmark script runs
unprofiled without conditionals around it.
"""

from __future__ import annotations

import contextlib
import ctypes
import functools
from typing import Callable, Iterator, Optional

# Must match GpuPolicy::measure_range in src/gpu/gpu_policy.h.
DEFAULT_RANGE = "tripwire/measure"


@functools.lru_cache(maxsize=1)
def _nvtx() -> Optional[tuple[Callable[[str], None], Callable[[], None]]]:
    """The best available push/pop pair, or None if NVTX is not reachable.

    PyTorch is tried first because it is already loaded in the runs this is
    built for and its binding is maintained; the direct library load is the
    fallback for a plain CUDA or CuPy program.
    """
    try:
        import torch  # noqa: PLC0415

        if torch.cuda.is_available():
            return (torch.cuda.nvtx.range_push, torch.cuda.nvtx.range_pop)
    except Exception:  # pragma: no cover - depends on the host's torch
        pass

    for name in ("libnvToolsExt.so.1", "libnvToolsExt.so"):
        try:
            library = ctypes.CDLL(name)
        except OSError:
            continue
        push = library.nvtxRangePushA
        push.argtypes = [ctypes.c_char_p]
        push.restype = ctypes.c_int
        pop = library.nvtxRangePop
        pop.restype = ctypes.c_int
        return (lambda label: push(label.encode()), lambda: pop())

    return None


def nvtx_available() -> bool:
    """Whether marking will actually emit anything."""
    return _nvtx() is not None


@contextlib.contextmanager
def measure(label: str = DEFAULT_RANGE) -> Iterator[None]:
    """Bracket the timed region with an NVTX range.

    The range is popped even if the body raises, so a benchmark that fails
    mid-measurement still produces a well-formed trace rather than an
    unterminated range that tripwire-gpu would discard.
    """
    handles = _nvtx()
    if handles is None:
        yield
        return
    push, pop = handles
    push(label)
    try:
        yield
    finally:
        pop()


def measure_iteration(index: int, label: str = DEFAULT_RANGE):
    """Bracket one iteration, tagged with its index.

    tripwire-gpu unions every range whose label is the configured one or that
    label followed by a space, so per-iteration tags stay readable in the
    Nsight timeline while still describing a single measured region.
    """
    return measure(f"{label} iter={index}")
