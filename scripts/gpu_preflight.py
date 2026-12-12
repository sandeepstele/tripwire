#!/usr/bin/env python3
"""Checks whether a machine can run the Tripwire GPU track.

Runs anywhere: an HPC compute node, a rented VM, or a Colab cell.

    python3 scripts/gpu_preflight.py

On a Slurm cluster the login node has no GPU, so submit it to a GPU node
instead and read the job's output:

    sbatch scripts/preflight.slurm

On Colab, paste this whole file into a cell.

It answers the questions that decide whether the GPU track is possible here,
and it answers them by doing the thing rather than by inspecting versions:

  1. Which GPU, how much memory, which compute capability
  2. Is there an nvcc, and does a two-stream CUDA program build and run
  3. Does `nsys profile --trace=cuda` work, and does its SQLite export contain
     CUPTI_ACTIVITY_KIND_KERNEL rows -- this is the decisive one, because that
     table's start, end and streamId columns are the entire evidence base for
     Tripwire GPU
  4. Do side streams show up as distinct stream IDs -- the exploit signal
     itself, not a proxy for it
  5. Does GPU metrics sampling work (expected to fail without root driver
     access; Tripwire GPU does not need it, so a failure here is not fatal)
  6. Does ptrace work, so Tripwire core can run on this box too
  7. Is there room for vLLM to serve a 7B model
  8. What the surrounding environment is: Slurm, modules, Apptainer, root

Nothing here needs the Tripwire repo. Output is a verdict per Plan 2 step.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

# ---------------------------------------------------------------- helpers ---

OK, WARN, BAD, SKIP = "PASS", "WARN", "FAIL", "SKIP"
results: list[tuple[str, str, str]] = []


def record(name: str, status: str, detail: str = "") -> None:
    results.append((name, status, detail))
    mark = {OK: "[ok]  ", WARN: "[warn]", BAD: "[FAIL]", SKIP: "[skip]"}[status]
    print(f"{mark} {name}" + (f" -- {detail}" if detail else ""), flush=True)


def run(command: list[str] | str, timeout: int = 300) -> tuple[int, str]:
    """Runs a command and returns (returncode, combined output)."""
    try:
        proc = subprocess.run(
            command,
            shell=isinstance(command, str),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, (proc.stdout + proc.stderr)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except FileNotFoundError as error:
        return 127, str(error)


def section(title: str) -> None:
    print(f"\n{'=' * 66}\n{title}\n{'=' * 66}", flush=True)


# ------------------------------------------------------------ the sources ---

CUDA_SOURCE = r"""
#include <cstdio>

// Deliberately shaped like the exploit this is testing for: the same kernel is
// launched on the default stream and on two side streams. A timer that watches
// only the default stream sees a third of the work.
__global__ void Scale(float* data, int n) {
  int i = blockIdx.x * blockDim.x + threadIdx.x;
  if (i < n) data[i] = data[i] * 2.0f + 1.0f;
}

int main() {
  const int n = 1 << 20;
  const int threads = 256;
  const int blocks = (n + threads - 1) / threads;

  float* device = nullptr;
  if (cudaMalloc(&device, n * sizeof(float)) != cudaSuccess) {
    printf("cudaMalloc failed\n");
    return 1;
  }
  cudaMemset(device, 0, n * sizeof(float));

  cudaStream_t side_a, side_b;
  cudaStreamCreate(&side_a);
  cudaStreamCreate(&side_b);

  Scale<<<blocks, threads>>>(device, n);                 // default stream
  Scale<<<blocks, threads, 0, side_a>>>(device, n);      // side stream 1
  Scale<<<blocks, threads, 0, side_b>>>(device, n);      // side stream 2

  cudaError_t status = cudaDeviceSynchronize();
  if (status != cudaSuccess) {
    printf("sync failed: %s\n", cudaGetErrorString(status));
    return 1;
  }

  cudaStreamDestroy(side_a);
  cudaStreamDestroy(side_b);
  cudaFree(device);
  printf("three launches done\n");
  return 0;
}
"""

PTRACE_SOURCE = r"""
/* The smallest thing that proves Tripwire core could run here: fork, let the
   child ask to be traced, and count syscall stops. If the container blocks the
   ptrace syscall, PTRACE_TRACEME fails and this prints why. */
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  pid_t child = fork();
  if (child < 0) { perror("fork"); return 1; }

  if (child == 0) {
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) {
      fprintf(stderr, "PTRACE_TRACEME failed: %s\n", strerror(errno));
      _exit(42);
    }
    raise(SIGSTOP);
    execlp("/bin/true", "true", (char*)NULL);
    _exit(127);
  }

  int status = 0;
  if (waitpid(child, &status, 0) < 0) { perror("waitpid"); return 1; }
  if (!WIFSTOPPED(status)) { printf("child did not stop\n"); return 1; }

  if (ptrace(PTRACE_SETOPTIONS, child, 0,
             (void*)(PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL)) != 0) {
    fprintf(stderr, "PTRACE_SETOPTIONS failed: %s\n", strerror(errno));
    return 1;
  }

  long stops = 0;
  ptrace(PTRACE_SYSCALL, child, 0, 0);
  while (1) {
    pid_t seen = waitpid(-1, &status, __WALL);
    if (seen < 0) break;
    if (WIFEXITED(status) || WIFSIGNALED(status)) break;
    if (WIFSTOPPED(status) && WSTOPSIG(status) == (SIGTRAP | 0x80)) ++stops;
    ptrace(PTRACE_SYSCALL, seen, 0, 0);
  }

  printf("syscall stops observed: %ld\n", stops);
  return stops > 0 ? 0 : 1;
}
"""

# --------------------------------------------------------------- the checks --

work = tempfile.mkdtemp(prefix="tripwire_preflight_")


def check_environment() -> None:
    section("1. Machine")
    print(f"python   {sys.version.split()[0]}")
    print(f"platform {os.uname().sysname} {os.uname().release} {os.uname().machine}")
    print(f"user     uid={os.getuid()} (root={os.getuid() == 0})")
    in_colab = "google.colab" in sys.modules or os.path.isdir("/content")
    print(f"colab    {in_colab}")

    code, out = run(
        "nvidia-smi --query-gpu=name,memory.total,driver_version,compute_cap "
        "--format=csv,noheader"
    )
    if code != 0:
        record("GPU present", BAD, "nvidia-smi failed; is a GPU runtime selected?")
        print(out.strip()[:400])
        return

    line = out.strip().splitlines()[0]
    print(f"gpu      {line}")
    fields = [f.strip() for f in line.split(",")]
    name, memory, driver = fields[0], fields[1], fields[2]
    capability = fields[3] if len(fields) > 3 else "?"
    record("GPU present", OK, f"{name}, {memory}, driver {driver}, sm {capability}")

    try:
        gigabytes = int(memory.split()[0]) / 1024
    except (ValueError, IndexError):
        gigabytes = 0.0

    # A 7B model in fp16 is about 15 GB of weights before any KV cache.
    if gigabytes >= 22:
        record("vLLM headroom for a 7B", OK, f"{gigabytes:.1f} GiB")
    elif gigabytes >= 15:
        record(
            "vLLM headroom for a 7B",
            WARN,
            f"{gigabytes:.1f} GiB: fp16 weights alone are ~15 GiB, so KV cache "
            "will be very tight. Try a 3B, or quantise",
        )
    else:
        record("vLLM headroom for a 7B", BAD, f"only {gigabytes:.1f} GiB")

    try:
        major = int(str(capability).split(".")[0])
        if major < 8:
            record(
                "vLLM kernel support",
                WARN,
                f"sm {capability}: no bfloat16 and no FlashAttention below "
                "sm 8.0; run with --dtype half",
            )
        else:
            record("vLLM kernel support", OK, f"sm {capability}")
    except (ValueError, IndexError):
        record("vLLM kernel support", SKIP, "could not read compute capability")


def check_hpc() -> None:
    """What kind of machine this is, and whether we are on the right one.

    A cluster changes the workflow in two ways that matter. There is no Docker
    and no root, so the dev container does not apply -- but neither is it
    needed, because the cluster is already x86-64 Linux with a module system.
    And the login node has no GPU, so anything GPU-related has to run inside a
    job.
    """
    section("1b. Surrounding environment")

    in_job = bool(os.environ.get("SLURM_JOB_ID"))
    has_slurm = shutil.which("sinfo") is not None or shutil.which("squeue") is not None

    if has_slurm:
        node = os.environ.get("SLURMD_NODENAME", os.uname().nodename)
        if in_job:
            record(
                "Slurm context",
                OK,
                f"job {os.environ['SLURM_JOB_ID']} on {node}, partition "
                f"{os.environ.get('SLURM_JOB_PARTITION', '?')}",
            )
        else:
            record(
                "Slurm context",
                WARN,
                "Slurm present but this is not a job. A login node has no "
                "GPU: submit with `sbatch scripts/preflight.slurm`",
            )
        code, out = run("sinfo -s -o '%P %a %l %D' 2>/dev/null | head -20")
        if code == 0 and out.strip():
            print("\n   partitions (name avail timelimit nodes):")
            for line in out.strip().splitlines()[:20]:
                print(f"   {line}")
    else:
        record("Slurm context", SKIP, "no Slurm; this is a plain machine")

    if os.environ.get("MODULEPATH"):
        paths = os.environ["MODULEPATH"].split(":")
        record("module system", OK, f"{len(paths)} path(s) on MODULEPATH")
        code, out = run(
            "bash -lc 'module -t avail 2>&1 | grep -iE \"^(cuda|nvhpc|nsight)\" | head -12'"
        )
        if out.strip():
            print("\n   relevant modules:")
            for line in out.strip().splitlines():
                print(f"   {line}")
    else:
        record("module system", SKIP, "no MODULEPATH")

    # Docker needs root; a cluster gives you Apptainer instead. Neither is
    # needed to build Tripwire on Linux -- this only reports what is there.
    if shutil.which("docker") is not None:
        code, _ = run("docker info")
        record(
            "containers",
            OK if code == 0 else WARN,
            "docker usable" if code == 0 else "docker present but not usable",
        )
    elif shutil.which("apptainer") or shutil.which("singularity"):
        tool = "apptainer" if shutil.which("apptainer") else "singularity"
        code, out = run([tool, "--version"])
        record(
            "containers",
            OK,
            f"{out.strip()[:40]}: no Docker here, and none needed -- this is "
            "already Linux, so build natively",
        )
    else:
        record("containers", SKIP, "no container runtime; build natively")


def check_nvcc() -> str | None:
    section("2. CUDA toolchain")
    if shutil.which("nvcc") is None:
        record("nvcc present", BAD, "no nvcc on PATH; install the CUDA toolkit")
        return None

    code, out = run(["nvcc", "--version"])
    version = ""
    for part in out.split():
        if part.startswith("V") and part[1:2].isdigit():
            version = part
    record("nvcc present", OK, version or out.strip().splitlines()[-1][:60])

    source = os.path.join(work, "streams.cu")
    binary = os.path.join(work, "streams")
    with open(source, "w", encoding="utf-8") as handle:
        handle.write(CUDA_SOURCE)

    code, out = run(["nvcc", "-O2", "-o", binary, source], timeout=600)
    if code != 0:
        record("two-stream program builds", BAD, out.strip()[-300:])
        return None
    record("two-stream program builds", OK)

    code, out = run([binary])
    if code != 0 or "three launches done" not in out:
        record("two-stream program runs", BAD, out.strip()[-300:])
        return None
    record("two-stream program runs", OK, "3 kernel launches on 3 streams")
    return binary


def check_nsys(binary: str | None) -> None:
    section("3. Nsight Systems -- the decisive check")

    if shutil.which("nsys") is None:
        record(
            "nsys present",
            BAD,
            "no nsys on PATH. On Colab try: "
            "apt-get -qq install -y nsight-systems-cli",
        )
        return
    code, out = run(["nsys", "--version"])
    record("nsys present", OK, out.strip().splitlines()[-1][:60] if out else "")

    if binary is None:
        record("nsys CUDA trace", SKIP, "no CUDA binary to profile")
        return

    report = os.path.join(work, "trace")
    code, out = run(
        [
            "nsys", "profile",
            "--trace=cuda",
            "--force-overwrite=true",
            "-o", report,
            binary,
        ],
        timeout=600,
    )
    produced = next(
        (report + ext for ext in (".nsys-rep", ".qdrep") if os.path.exists(report + ext)),
        None,
    )
    if produced is None:
        record("nsys CUDA trace", BAD, out.strip()[-500:])
        return
    record("nsys CUDA trace", OK, os.path.basename(produced))

    sqlite_path = os.path.join(work, "trace.sqlite")
    code, out = run(
        [
            "nsys", "export",
            "--type", "sqlite",
            "--force-overwrite=true",
            "-o", sqlite_path,
            produced,
        ],
        timeout=600,
    )
    if not os.path.exists(sqlite_path):
        record("SQLite export", BAD, out.strip()[-500:])
        return
    size = os.path.getsize(sqlite_path) / 1024
    record("SQLite export", OK, f"{size:.0f} KiB")

    # The table Tripwire GPU reads. Its columns are the whole evidence base.
    import sqlite3

    connection = sqlite3.connect(sqlite_path)
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        kernel_table = "CUPTI_ACTIVITY_KIND_KERNEL"
        if kernel_table not in tables:
            record(
                "CUPTI_ACTIVITY_KIND_KERNEL table",
                BAD,
                f"absent. {len(tables)} tables exported; this is what Tripwire "
                "GPU needs",
            )
            return

        rows = list(
            connection.execute(
                f"SELECT streamId, COUNT(*), MIN(start), MAX(end) "
                f"FROM {kernel_table} GROUP BY streamId ORDER BY streamId"
            )
        )
        total = sum(row[1] for row in rows)
        record(
            "CUPTI_ACTIVITY_KIND_KERNEL table",
            OK,
            f"{total} kernel rows across {len(rows)} stream(s)",
        )

        print("\n   stream  kernels  span (ns)")
        for stream_id, count, first, last in rows:
            print(f"   {str(stream_id):>6}  {count:>7}  {int(last) - int(first):>9}")

        # This is the exploit signal: work parked on a stream the default-stream
        # timer never looks at.
        if len(rows) >= 2:
            record(
                "side streams are distinguishable",
                OK,
                f"{len(rows)} distinct stream IDs -- the side-stream check is "
                "implementable here",
            )
        else:
            record(
                "side streams are distinguishable",
                BAD,
                "only one stream ID in the trace, so side-stream work cannot "
                "be told from default-stream work",
            )
    finally:
        connection.close()

    # Expected to fail without root driver access. Tripwire GPU does not need
    # it, so this is reported for completeness, not as a blocker.
    code, out = run(
        [
            "nsys", "profile",
            "--gpu-metrics-devices=all",
            "--force-overwrite=true",
            "-o", os.path.join(work, "metrics"),
            binary,
        ],
        timeout=600,
    )
    if code == 0:
        record("GPU metrics sampling (not needed)", OK, "counters available too")
    else:
        hint = "permission denied" if "ERR_NVGPUCTRPERM" in out or "permission" in out.lower() else "unavailable"
        record(
            "GPU metrics sampling (not needed)",
            WARN,
            f"{hint}; expected on a managed runtime and not required",
        )


def check_ptrace() -> None:
    section("4. ptrace, for running Tripwire core here too")

    compiler = shutil.which("cc") or shutil.which("gcc")
    if compiler is None:
        record("ptrace works", SKIP, "no C compiler")
        return

    source = os.path.join(work, "ptrace_check.c")
    binary = os.path.join(work, "ptrace_check")
    with open(source, "w", encoding="utf-8") as handle:
        handle.write(PTRACE_SOURCE)

    code, out = run([compiler, "-O1", "-o", binary, source])
    if code != 0:
        record("ptrace probe builds", BAD, out.strip()[-300:])
        return

    code, out = run([binary], timeout=60)
    if code == 0 and "syscall stops observed" in out:
        record("ptrace works", OK, out.strip().splitlines()[-1])
    else:
        record(
            "ptrace works",
            BAD,
            (out.strip()[-300:] or f"exit {code}")
            + " | a container needs --cap-add=SYS_PTRACE and "
            "--security-opt seccomp=unconfined",
        )


def verdict() -> int:
    section("Verdict for the Tripwire GPU track")

    def status_of(name: str) -> str:
        return next((s for n, s, _ in results if n == name), SKIP)

    gpu = status_of("GPU present")
    trace = status_of("CUPTI_ACTIVITY_KIND_KERNEL table")
    streams = status_of("side streams are distinguishable")
    vllm_memory = status_of("vLLM headroom for a 7B")
    ptrace = status_of("ptrace works")

    lines = []
    if gpu == OK and trace == OK and streams == OK:
        lines.append(
            "tripwire-gpu: BUILDABLE HERE. The trace carries per-stream kernel "
            "timing, which is all the side-stream and work-after-timer checks "
            "need."
        )
    else:
        lines.append(
            "tripwire-gpu: BLOCKED. Without per-stream kernel rows there is no "
            "evidence to check. See the failures above."
        )

    if vllm_memory == OK:
        lines.append("vLLM serving: fits.")
    elif vllm_memory == WARN:
        lines.append(
            "vLLM serving: tight. Serve a 3B instead of a 7B, or quantise, or "
            "do the serving step on a bigger box."
        )
    else:
        lines.append("vLLM serving: not here.")

    machine = os.uname().machine
    lines.append(
        f"tripwire core on {machine}: "
        + (
            "works here too."
            if ptrace == OK
            else "cannot run here; the container blocks ptrace."
        )
    )
    if shutil.which("sinfo") or os.environ.get("SLURM_JOB_ID"):
        lines.append(
            "\nOn a cluster: a dedicated allocation gives the stable timings "
            "the measured numbers need. Build natively with the module "
            "system; the Docker dev container is the Mac-only path."
        )
    else:
        lines.append(
            "\nRemember the session model: a managed runtime can disconnect "
            "and takes the filesystem with it. Good for building and "
            "verifying, poor for the numbers that go in a README."
        )

    for line in lines:
        print(line)

    failures = [f"{n}: {d}" for n, s, d in results if s == BAD]
    if failures:
        print(f"\n{len(failures)} check(s) failed:")
        for failure in failures:
            print(f"  - {failure}")

    print(f"\nartifacts left in {work}")
    return 1 if failures else 0


def main() -> int:
    print("Tripwire GPU preflight")
    check_environment()
    check_hpc()
    binary = check_nvcc()
    check_nsys(binary)
    check_ptrace()
    return verdict()


if __name__ == "__main__":
    sys.exit(main())
