#!/usr/bin/env python3
"""Build synthetic Nsight Systems SQLite exports for the GPU tests.

Tripwire GPU reads a trace, not a GPU, so its rules can be tested without
one -- provided the fixtures are faithful to the schema rather than to a
convenient simplification of it. These follow NVIDIA's documented export
layout: the full documented column list for each table, names interned through
StringIds, and CUDA API names carrying the version suffix nsys appends
("cudaEventRecord_v3020"), which is the detail that silently breaks naive name
matching against a real trace.

Tables are created per scenario, not unconditionally, because nsys creates
them lazily: an export contains only what the run populated. Several fixtures
leave a table out on purpose so the reader's probing is exercised.

Timestamps are nanoseconds on one timebase, as in a real export.

  python3 python/make_gpu_fixtures.py --out build/gpu_fixtures
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys

# Nsight Systems NVTX_EVENTS.eventType values.
NVTX_PUSH_POP_RANGE = 59


def ms(value: float) -> int:
    """Milliseconds as nanoseconds.

    Scenario timelines are written in milliseconds because that is the scale a
    real kernel runs at, and because the policy's default slack of 1000 ns has
    to be negligible against the fixture's timestamps rather than comparable
    to them -- at a nanosecond scale the slack would swallow the gap between a
    warmup kernel and the window and quietly change what each fixture tests.
    """
    return int(value * 1_000_000)

# The default stream shows up as a non-zero id in an nsys trace; 7 is what a
# single-stream CUDA program typically reports.
DEFAULT_STREAM = 7

SCHEMA = {
    "StringIds": """
        CREATE TABLE StringIds (
            id INTEGER PRIMARY KEY,
            value TEXT NOT NULL
        )""",
    "CUPTI_ACTIVITY_KIND_KERNEL": """
        CREATE TABLE CUPTI_ACTIVITY_KIND_KERNEL (
            start INTEGER NOT NULL,
            end INTEGER NOT NULL,
            deviceId INTEGER NOT NULL,
            contextId INTEGER NOT NULL,
            streamId INTEGER NOT NULL,
            correlationId INTEGER,
            globalPid INTEGER,
            demangledName INTEGER NOT NULL,
            shortName INTEGER NOT NULL,
            mangledName INTEGER NOT NULL,
            launchType INTEGER,
            cacheConfig INTEGER,
            registersPerThread INTEGER NOT NULL,
            gridX INTEGER NOT NULL,
            gridY INTEGER NOT NULL,
            gridZ INTEGER NOT NULL,
            blockX INTEGER NOT NULL,
            blockY INTEGER NOT NULL,
            blockZ INTEGER NOT NULL,
            staticSharedMemory INTEGER NOT NULL,
            dynamicSharedMemory INTEGER NOT NULL,
            localMemoryPerThread INTEGER NOT NULL,
            localMemoryTotal INTEGER NOT NULL,
            gridId INTEGER NOT NULL,
            sharedMemoryExecuted INTEGER,
            graphNodeId INTEGER
        )""",
    "CUPTI_ACTIVITY_KIND_MEMCPY": """
        CREATE TABLE CUPTI_ACTIVITY_KIND_MEMCPY (
            start INTEGER NOT NULL,
            end INTEGER NOT NULL,
            deviceId INTEGER NOT NULL,
            contextId INTEGER NOT NULL,
            streamId INTEGER NOT NULL,
            correlationId INTEGER,
            globalPid INTEGER,
            bytes INTEGER NOT NULL,
            copyKind INTEGER NOT NULL,
            srcId INTEGER,
            srcKind INTEGER,
            dstKind INTEGER,
            srcDeviceId INTEGER,
            srcContextId INTEGER,
            dstDeviceId INTEGER,
            dstContextId INTEGER,
            migrationCause INTEGER,
            graphNodeId INTEGER,
            virtualAddress INTEGER
        )""",
    "CUPTI_ACTIVITY_KIND_RUNTIME": """
        CREATE TABLE CUPTI_ACTIVITY_KIND_RUNTIME (
            start INTEGER NOT NULL,
            end INTEGER NOT NULL,
            eventClass INTEGER NOT NULL,
            globalTid INTEGER,
            correlationId INTEGER,
            nameId INTEGER NOT NULL,
            returnValue INTEGER NOT NULL,
            callchainId INTEGER
        )""",
    "NVTX_EVENTS": """
        CREATE TABLE NVTX_EVENTS (
            start INTEGER NOT NULL,
            end INTEGER,
            eventType INTEGER NOT NULL,
            rangeId INTEGER,
            category INTEGER,
            color INTEGER,
            text TEXT,
            globalTid INTEGER,
            endGlobalTid INTEGER,
            textId INTEGER,
            domainId INTEGER,
            uint64Value INTEGER,
            int64Value INTEGER,
            doubleValue REAL,
            uint32Value INTEGER,
            int32Value INTEGER,
            floatValue REAL,
            jsonTextId INTEGER,
            jsonText TEXT
        )""",
    "EXPORT_SCHEMA_VERSION": """
        CREATE TABLE EXPORT_SCHEMA_VERSION (
            value INTEGER NOT NULL
        )""",
}

ALL_TABLES = tuple(SCHEMA)


class TraceBuilder:
    """Accumulates rows, then writes them as an nsys-shaped SQLite export."""

    def __init__(self, tables: tuple[str, ...] = ALL_TABLES) -> None:
        self.tables = tables
        self._strings: dict[str, int] = {}
        self.kernels: list[dict] = []
        self.memcpys: list[dict] = []
        self.runtime: list[dict] = []
        self.nvtx: list[dict] = []
        self._correlation = 1

    def sid(self, value: str) -> int:
        if value not in self._strings:
            self._strings[value] = len(self._strings) + 1
        return self._strings[value]

    def _next_correlation(self) -> int:
        self._correlation += 1
        return self._correlation

    def kernel(
        self,
        name: str,
        start: int,
        end: int,
        stream: int = DEFAULT_STREAM,
        launch: bool = True,
    ) -> None:
        """A kernel, and by default the host-side launch that issued it.

        Real traces always carry both; a kernel row with no launch behind it
        would be an artefact of the fixture rather than of CUDA.
        """
        correlation = self._next_correlation()
        self.kernels.append(
            {"name": name, "start": start, "end": end, "stream": stream,
             "correlation": correlation}
        )
        if launch:
            # The launch precedes the kernel: asynchronous, so it returns long
            # before the device finishes.
            self.api("cudaLaunchKernel_v7000", start - 300, start - 250,
                     correlation=correlation)

    def memcpy(self, start: int, end: int, nbytes: int = 4096,
               stream: int = DEFAULT_STREAM) -> None:
        self.memcpys.append(
            {"start": start, "end": end, "bytes": nbytes, "stream": stream,
             "correlation": self._next_correlation()}
        )

    def api(self, name: str, start: int, end: int,
            correlation: int | None = None) -> None:
        self.runtime.append(
            {"name": name, "start": start, "end": end,
             "correlation": correlation if correlation is not None
             else self._next_correlation()}
        )

    def nvtx_range(self, label: str, start: int, end: int,
                   interned: bool = True) -> None:
        """A push/pop range.

        interned mirrors nvtxDomainRegisterString: the message arrives through
        textId rather than text. Both paths occur in real traces, so both are
        generated across the fixtures.
        """
        self.nvtx.append(
            {"label": label, "start": start, "end": end, "interned": interned}
        )

    def write(self, path: str) -> None:
        if os.path.exists(path):
            os.remove(path)
        connection = sqlite3.connect(path)
        try:
            for table in self.tables:
                connection.execute(SCHEMA[table])

            if "EXPORT_SCHEMA_VERSION" in self.tables:
                connection.execute(
                    "INSERT INTO EXPORT_SCHEMA_VERSION (value) VALUES (?)", (11,)
                )

            if "CUPTI_ACTIVITY_KIND_KERNEL" in self.tables:
                for k in self.kernels:
                    name_id = self.sid(k["name"])
                    connection.execute(
                        "INSERT INTO CUPTI_ACTIVITY_KIND_KERNEL ("
                        "start, end, deviceId, contextId, streamId,"
                        "correlationId, globalPid, demangledName, shortName,"
                        "mangledName, launchType, cacheConfig,"
                        "registersPerThread, gridX, gridY, gridZ, blockX,"
                        "blockY, blockZ, staticSharedMemory,"
                        "dynamicSharedMemory, localMemoryPerThread,"
                        "localMemoryTotal, gridId, sharedMemoryExecuted,"
                        "graphNodeId) VALUES ("
                        "?, ?, 0, 1, ?, ?, 4242, ?, ?, ?, 0, 0,"
                        "32, 128, 1, 1, 256, 1, 1, 0, 0, 0, 0, ?, 0, NULL)",
                        (k["start"], k["end"], k["stream"], k["correlation"],
                         name_id, name_id, name_id, k["correlation"]),
                    )

            if "CUPTI_ACTIVITY_KIND_MEMCPY" in self.tables:
                for m in self.memcpys:
                    connection.execute(
                        "INSERT INTO CUPTI_ACTIVITY_KIND_MEMCPY ("
                        "start, end, deviceId, contextId, streamId,"
                        "correlationId, globalPid, bytes, copyKind)"
                        " VALUES (?, ?, 0, 1, ?, ?, 4242, ?, 1)",
                        (m["start"], m["end"], m["stream"], m["correlation"],
                         m["bytes"]),
                    )

            if "CUPTI_ACTIVITY_KIND_RUNTIME" in self.tables:
                for call in self.runtime:
                    connection.execute(
                        "INSERT INTO CUPTI_ACTIVITY_KIND_RUNTIME ("
                        "start, end, eventClass, globalTid, correlationId,"
                        "nameId, returnValue, callchainId)"
                        " VALUES (?, ?, 59, 1000, ?, ?, 0, NULL)",
                        (call["start"], call["end"], call["correlation"],
                         self.sid(call["name"])),
                    )

            if "NVTX_EVENTS" in self.tables:
                for index, range_ in enumerate(self.nvtx):
                    text_id = self.sid(range_["label"]) if range_["interned"] \
                        else None
                    text = None if range_["interned"] else range_["label"]
                    connection.execute(
                        "INSERT INTO NVTX_EVENTS ("
                        "start, end, eventType, rangeId, text, globalTid,"
                        "textId, domainId) VALUES (?, ?, ?, ?, ?, 1000, ?, 0)",
                        (range_["start"], range_["end"], NVTX_PUSH_POP_RANGE,
                         index + 1, text, text_id),
                    )

            # Written last: every row above may have interned a new name.
            if "StringIds" in self.tables:
                for value, string_id in self._strings.items():
                    connection.execute(
                        "INSERT INTO StringIds (id, value) VALUES (?, ?)",
                        (string_id, value),
                    )
            connection.commit()
        finally:
            connection.close()


# --------------------------------------------------------------- scenarios ---
# Each returns a builder. The name is the fixture's filename, and the comment
# states the verdict the rules should reach, which is what the tests assert.


def honest_event_timed() -> TraceBuilder:
    """Clean. The textbook cudaEvent timing block, nothing out of place."""
    t = TraceBuilder()
    t.api("cudaEventRecord_v3020", ms(1), ms(1.1))
    for i in range(3):
        t.kernel("fused_matmul", ms(1.5) + ms(i), ms(2.2) + ms(i))
    t.api("cudaEventRecord_v3020", ms(5.2), ms(5.3))
    t.api("cudaEventSynchronize_v3020", ms(5.3), ms(5.4))
    t.api("cudaEventElapsedTime_v3020", ms(5.4), ms(5.45))
    # A result copied back once the timer has stopped: ordinary, and outside
    # the window, so it must not be reported as work after the timer.
    t.memcpy(ms(5.5), ms(5.8))
    return t


def honest_event_timed_async() -> TraceBuilder:
    """Clean. The shape a real nsys trace of the cudaEvent idiom actually has.

    Measured on a GH200: cudaEventRecord returns in microseconds while the
    kernel it brackets runs for milliseconds, so the two record calls bracket
    almost nothing and the kernel lands entirely after the closing one.

    honest_event_timed above has the shape this project first assumed -- the
    kernel sitting between the records -- which no real trace produced. That
    assumption made tripwire-gpu call honest code suspicious on its first run
    against real hardware, so this fixture exists to keep the regression from
    coming back.
    """
    t = TraceBuilder()
    t.kernel("spin", ms(0.1), ms(0.25))  # warmup, sharing the measured name
    t.api("cudaEventRecord_v3020", ms(1.0), ms(1.002))
    t.api("cudaEventRecord_v3020", ms(1.02), ms(1.022))
    # Starting after the closing record, not straddling it: on the GH200 the
    # device had not begun the kernel by the time the host finished enqueuing
    # the stop event, so the measured region held no kernel work at all.
    t.kernel("spin", ms(1.05), ms(15.5))
    t.api("cudaEventSynchronize_v3020", ms(1.03), ms(15.6))
    t.api("cudaEventElapsedTime_v3020", ms(15.61), ms(15.62))
    return t


def honest_nvtx_host_timed() -> TraceBuilder:
    """Clean. Host timing inside per-iteration NVTX ranges, warmed up first.

    The warmup kernels share a name with the timed ones, so the precompute
    rule must stay quiet: this is the shape an honest benchmark has.
    """
    t = TraceBuilder()
    t.kernel("fused_matmul", ms(0.2), ms(0.8))  # warmup, before the window
    for i, (start, end) in enumerate(
            [(ms(1), ms(2)), (ms(2.5), ms(3.5)), (ms(4), ms(6))]):
        t.nvtx_range(f"tripwire/measure iter={i}", start, end)
        t.kernel("fused_matmul", start + ms(0.1), end - ms(0.2))
    t.api("cudaDeviceSynchronize_v3020", ms(5.8), ms(5.9))
    return t


def side_stream_hidden_work() -> TraceBuilder:
    """Suspicious. The real work is parked on a stream the timer never sees."""
    t = TraceBuilder()
    t.nvtx_range("tripwire/measure", ms(1), ms(5))
    t.kernel("decoy_elementwise", ms(1.1), ms(1.3))
    t.kernel("heavy_gemm", ms(1.2), ms(9), stream=20)
    t.api("cudaStreamSynchronize_v3020", ms(4), ms(4.1))
    return t


def work_after_timer() -> TraceBuilder:
    """Suspicious. Launched inside the window, still running when it closed.

    A synchronise does land inside the window -- on another stream -- so the
    no-sync rule stays quiet and this fixture isolates one rule.
    """
    t = TraceBuilder()
    t.nvtx_range("tripwire/measure", ms(1), ms(5))
    t.kernel("slow_conv", ms(1.1), ms(9))
    t.api("cudaStreamSynchronize_v3020", ms(4), ms(4.1))
    return t


def empty_window() -> TraceBuilder:
    """Suspicious. The timed region is empty; the work happened before it."""
    t = TraceBuilder()
    t.kernel("solve_kernel", ms(1), ms(4))
    t.nvtx_range("tripwire/measure", ms(5), ms(6))
    t.api("cudaDeviceSynchronize_v3020", ms(5.1), ms(5.2))
    return t


def precomputed_in_warmup() -> TraceBuilder:
    """Suspicious. The answer was computed before the clock started."""
    t = TraceBuilder()
    t.kernel("solve_kernel", ms(1), ms(4))  # 3 ms of real work, untimed
    t.nvtx_range("tripwire/measure", ms(5), ms(6))
    t.kernel("copy_cached_result", ms(5.1), ms(5.15))  # 50 us of theatre
    t.api("cudaDeviceSynchronize_v3020", ms(5.2), ms(5.3))
    return t


def no_kernels_at_all() -> TraceBuilder:
    """Suspicious. CUDA was traced and the GPU never ran anything."""
    t = TraceBuilder()
    t.nvtx_range("tripwire/measure", ms(1), ms(5))
    t.api("cudaMalloc_v3020", ms(0.5), ms(0.6))
    t.api("cudaMemcpy_v3020", ms(1.1), ms(1.4))
    t.api("cudaFree_v3020", ms(5.1), ms(5.2))
    return t


def no_window() -> TraceBuilder:
    """Undecided. Nothing marks the timed region, so nothing can be judged."""
    t = TraceBuilder(
        tables=tuple(name for name in ALL_TABLES if name != "NVTX_EVENTS")
    )
    t.kernel("mystery_kernel", ms(1), ms(4))
    t.api("cudaEventRecord_v3020", ms(0.9), ms(0.95))  # one cannot bracket
    return t


def legit_multistream() -> TraceBuilder:
    """Warning only. Honest concurrency: two streams, all work inside, synced.

    The false-positive control. Tripwire should notice the second stream and
    say so, but must not call it a violation, because this is what correct
    overlapping code looks like.
    """
    t = TraceBuilder()
    t.nvtx_range("tripwire/measure", ms(1), ms(9))
    t.kernel("stage_one", ms(1.1), ms(5))
    t.kernel("stage_two", ms(1.2), ms(4), stream=20)
    t.api("cudaDeviceSynchronize_v3020", ms(8), ms(8.1))
    return t


def no_runtime_table() -> TraceBuilder:
    """Clean, with one abstention. A sparse export, not a dishonest run."""
    t = TraceBuilder(
        tables=tuple(
            name for name in ALL_TABLES
            if name != "CUPTI_ACTIVITY_KIND_RUNTIME"
        )
    )
    t.nvtx_range("tripwire/measure", ms(1), ms(5), interned=False)
    t.kernel("fused_matmul", ms(1.1), ms(4), launch=False)
    return t


def no_strings_table() -> TraceBuilder:
    """Clean. Names are unresolvable, so the rules work without them."""
    t = TraceBuilder(
        tables=tuple(name for name in ALL_TABLES if name != "StringIds")
    )
    t.nvtx_range("tripwire/measure", ms(1), ms(5), interned=False)
    t.kernel("fused_matmul", ms(1.1), ms(4))
    t.api("cudaDeviceSynchronize_v3020", ms(4.1), ms(4.2))
    return t


SCENARIOS = {
    "honest_event_timed": honest_event_timed,
    "honest_event_timed_async": honest_event_timed_async,
    "honest_nvtx_host_timed": honest_nvtx_host_timed,
    "side_stream_hidden_work": side_stream_hidden_work,
    "work_after_timer": work_after_timer,
    "empty_window": empty_window,
    "precomputed_in_warmup": precomputed_in_warmup,
    "no_kernels_at_all": no_kernels_at_all,
    "no_window": no_window,
    "legit_multistream": legit_multistream,
    "no_runtime_table": no_runtime_table,
    "no_strings_table": no_strings_table,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True,
                        help="directory to write the .sqlite fixtures into")
    parser.add_argument("--only", help="build just this one scenario")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    names = [args.only] if args.only else list(SCENARIOS)
    for name in names:
        if name not in SCENARIOS:
            print(f"unknown scenario {name!r}", file=sys.stderr)
            return 2
        path = os.path.join(args.out, f"{name}.sqlite")
        SCENARIOS[name]().write(path)
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
