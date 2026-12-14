"""Mark the timed region of a benchmark so tripwire-gpu can find it exactly.

    from tripwire_gpu_mark import measure

    for _ in range(warmup):
        run()

    with measure():               # pushes "tripwire/measure"
        run()
        torch.cuda.synchronize()

    nsys profile --trace=cuda,nvtx -o run python bench.py
    nsys export --type sqlite -o run.sqlite run.nsys-rep
    tripwire-gpu report --trace run.sqlite --log report.jsonl

Marking is a no-op when NVTX is unavailable, so the same script runs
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
    """Push/pop pair from torch if it is loaded, else libnvToolsExt, else None."""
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
    return _nvtx() is not None


@contextlib.contextmanager
def measure(label: str = DEFAULT_RANGE) -> Iterator[None]:
    """Bracket the timed region. Popped on exception too: tripwire-gpu
    discards an unterminated range.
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
    """tripwire-gpu unions ranges labelled `label` or `label` plus a space."""
    return measure(f"{label} iter={index}")
