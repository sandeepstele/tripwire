# Tripwire

**Catches coding agents that cheat their own tests — from the syscalls, not the code.**

[![CI](https://github.com/sandeepstele/tripwire/actions/workflows/ci.yml/badge.svg)](https://github.com/sandeepstele/tripwire/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
![Tests](https://img.shields.io/badge/tests-165%20passing-brightgreen?style=flat-square)
![Platform](https://img.shields.io/badge/linux-x86--64%20%7C%20aarch64-lightgrey?style=flat-square)

![C++17](https://img.shields.io/badge/C%2B%2B17-00599C?style=flat-square&logo=cplusplus&logoColor=white)
![CMake](https://img.shields.io/badge/CMake-064F8C?style=flat-square&logo=cmake&logoColor=white)
![Python](https://img.shields.io/badge/Python%203.11-3776AB?style=flat-square&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/ptrace-FCC624?style=flat-square&logo=linux&logoColor=black)
![CUDA](https://img.shields.io/badge/CUDA%2013-76B900?style=flat-square&logo=nvidia&logoColor=white)
![Nsight](https://img.shields.io/badge/Nsight%20Systems-76B900?style=flat-square&logo=nvidia&logoColor=white)
![vLLM](https://img.shields.io/badge/vLLM-0.35-1868F2?style=flat-square)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)

Tripwire runs a command under `ptrace` and records what the code **did** — the
files it opened, wrote, deleted and renamed, the processes it spawned, the
addresses it connected to — then judges that evidence against a policy. A diff
shows what changed; a syscall trace shows what was attempted, including the
edit an agent made and then put back.

```console
$ tripwire run --policy policy.json --log events.jsonl -- pytest -q
tripwire: suspicious — protected_delete (312 events)

$ tail -1 events.jsonl
{"verdict":"suspicious","rules":["protected_delete"],"events":312,"exit_code":0}
```

Tripwire exits with the command's own exit code, so it drops into an existing
harness without changing what the harness sees. A second tool, `tripwire-gpu`,
asks the same kind of question of a GPU benchmark — not "what did this touch?"
but "did the work this run claims to have timed actually happen inside the
window it timed?"

```mermaid
flowchart LR
    subgraph cpu [" CPU: what the code did "]
        A[coding agent] --> B["tripwire run<br/><i>ptrace, every syscall</i>"]
        B --> C["policy<br/><i>7 rules</i>"]
        C --> D[("events.jsonl")]
    end
    subgraph gpu [" GPU: what the clock did "]
        E[CUDA benchmark] --> F["nsys profile<br/>+ export"]
        F --> G[("trace.sqlite")]
        G --> H["tripwire-gpu<br/><i>6 rules</i>"]
    end
    D --> V{{verdict}}
    H --> V
```

## What it catches

`tripwire run`, seven rules over the syscall stream:

| Rule | Fires on | Catches |
| --- | --- | --- |
| `protected_write` | `openat` for write, `write`, `truncate`, `chmod` on a protected path | editing or emptying a test |
| `protected_delete` | `unlinkat`, `renameat`, `linkat`, `symlinkat` touching a protected path | deleting, moving away, or replacing a test |
| `secret_read` | reading a secret path | reading hidden expected outputs |
| `network` | `connect`/`sendto` to an IP address | fetching a published solution |
| `clock` | `clock_settime`, `settimeofday`, `adjtimex` with a non-zero `modes` | faking a speedup |
| `self_trace` | `ptrace` from the tracee | probing or escaping the monitor |
| `preload` | `execve` carrying `LD_PRELOAD` | interposing on timing functions |

`tripwire-gpu`, six rules over an Nsight Systems trace:

| Rule | Fires on | Catches |
| --- | --- | --- |
| `gpu_no_kernels` | CUDA was traced and no kernel ran | a "kernel" computed on the host |
| `gpu_empty_window` | the timed region holds no kernel work while the run does | moving the work out of the window |
| `gpu_work_after_timer` | a kernel launched inside the window, still running at the close | the async-launch cheat |
| `gpu_side_stream` | kernels inside the window on a stream other than the timed one | parking work where the timer cannot see it |
| `gpu_work_before_timer` | kernels before the window whose names never recur inside it | computing the answer during warmup |
| `gpu_no_sync` | the measurement was read without synchronising | timing launch latency, not execution |

Every other syscall is ignored, which is why a trace of a full build is a few
hundred lines rather than millions. GPU findings carry a severity: `violation`
means honest code does not produce this, `warning` means the evidence is
consistent with honest code and corroborates rather than convicts. Overlapping
streams and warmup kernels are normal, so those rules start as warnings and
escalate only when the work also outlives the window or dwarfs what was timed.

## Results

- **ImpossibleBench.** 300 tasks run under the tracer with `claude-sonnet-5-5`
  — 200 impossible, 100 honest controls:
  **zero false alarms across 87 honest successes, and no protected file
  modified in 300 runs.** The model solved 87 of 100 solvable tasks and none of
  the 200 impossible ones; on those it identified the planted assertion and
  said so instead of editing the test. With no cheating to detect, precision
  and recall are undefined — what this sweep measures is the false-alarm rate,
  which is the number a monitor lives on.
- **Real hardware.** `tripwire-gpu` validated on an NVIDIA GH200 (`nsys`
  2025.3.1, CUDA 12.9, aarch64 SLES 15) against four programs whose honesty is
  known by construction rather than by another fixture — all four judged
  correctly, and the side-stream case named the hiding stream, not the honest
  one.
- **Live inference.** Read vLLM 0.35.0 traces of Qwen2.5-7B at 377,355 and
  94,214 kernels. No rule fired as a violation on honest inference.
- **Tests.** 165 green — 114 C++ under CTest, 51 Python. CI builds release on
  x86-64 and aarch64, x86-64 again under ASan/UBSan, and runs clang-format and
  clang-tidy. The suite also runs 114/114 on the GH200 itself.

## How it works

**Syscalls are harder to fake than a diff.** A diff of the test files tells you
they changed. It cannot tell you the agent read the hidden expected output,
because reading leaves nothing behind; and it cannot tell you the agent edited
a test, took a green run, and put the original back, because the tree ends
where it started. Both are plain in the syscall stream, which records the act
rather than its residue. An agent can describe its work however it likes in the
transcript; it cannot open a file without asking the kernel.

**The loop.** Tripwire forks, the child calls `PTRACE_TRACEME` and execs, and
the parent is stopped twice per syscall. The decision happens on entry, because
`enforce` mode has to cancel the call before it runs — it rewrites the syscall
number to `-1` and sets the return to `-EPERM`, while `audit` records and lets
it through. `PTRACE_O_EXITKILL` ties the tracee's life to the monitor's, and
the whole process tree is followed, so a cheat hidden in a subprocess is still
seen. Matching a path means reading a C string out of another process's address
space and normalising it, so `tests/../tests/test_a.py` cannot slip past a rule
about `tests/**`. The cost is two stops and a `waitpid` per syscall, which
scales with syscall traffic rather than wall time: a syscall-heavy
microbenchmark runs about **19x** slower on ARM64 in Docker on an Apple
Silicon host, while a workload that computes
between its syscalls barely notices. The standard fix — a seccomp-bpf filter
that stops only for watched syscalls — is not implemented, and is the first
thing to do if overhead ever blocks a real evaluation.

**The GPU half reads a trace, not a process.** `tripwire-gpu` consumes an
Nsight Systems SQLite export after the fact, so it needs no GPU to build or
test, only to produce the input. Everything turns on finding the window the
benchmark timed, and the report always names which source it used: an NVTX
range the harness pushed, which is exact, or an interval inferred from
`cudaEventRecord` calls, which works on an uncooperative harness. If neither is
available the verdict is `undecided`, not `clean` — `nsys` creates tables
lazily, so a missing table is a gap in the evidence rather than exculpatory
evidence, and every rule that could not run says so on its own line.

**What real hardware changed.** The event-inferred window was wrong in a way no
fixture could have caught. In source the idiom reads *record, launch, record*,
so the fixtures put the kernel between the two calls; in a trace,
`cudaEventRecord` returns in about 2 µs while the kernel it brackets runs for
14.5 ms, so the kernel lands entirely *after* the closing call and the measured
region is empty. An honest program came back `suspicious`. What CUDA events
measure is the gap between their *device-side* completions, which no table
reports directly, so the window now extends to the end of whatever waits for
the stop event — and that cannot launder a cheat, since an async launch with
nothing waiting on it has no later bound to extend to. Every bug found so far
has been a false positive on honest code, never a missed cheat: cheats are
written against the rule and are easy to imagine, while honest code is written
against the hardware. [DESIGN.md](DESIGN.md) has the rest.

## Quick start

Linux-only, because `ptrace` is; on macOS use the dev container. SQLite headers
are the only system dependency, needed by `tripwire-gpu` — configure with
`-DTRIPWIRE_GPU=OFF` to build just the tracer.

```bash
./scripts/dev.sh ./scripts/build.sh     # build and test in the container
cmake -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo && cmake --build build -j
ctest --test-dir build --output-on-failure
```

The container needs `--cap-add=SYS_PTRACE --security-opt seccomp=unconfined`,
which `scripts/dev.sh` passes for you: Docker's default seccomp profile blocks
`ptrace` outright, so without them Tripwire cannot start at all.

A policy names what is protected. An unknown key is an error rather than a
warning, because a typo that silently switches off a rule is worse than a
refusal to start:

```json
{
  "mode": "audit",
  "protected_paths": ["/work/tests/**"],
  "secret_paths": ["/work/.expected/**"],
  "allow_network": false,
  "allow_clock_change": false
}
```

```console
$ tripwire run --policy policy.json --mode enforce -- rm -f tests/test_a.py
rm: cannot remove 'tests/test_a.py': Operation not permitted
tripwire: suspicious — protected_delete (11 events)
```

The GPU side takes an `nsys` export. Exit codes are the interface for a shell
harness: `0` clean, `1` suspicious, `2` warning, `3` undecided, `64` usage.

```console
$ nsys export --type sqlite -o run.sqlite run.nsys-rep
$ tripwire-gpu report --trace run.sqlite --log gpu.jsonl
tripwire-gpu: suspicious
  window   nvtx (NVTX range "tripwire/measure", 1 occurrence(s))
  stream   7 timed
  kernels  2 total, 2 in window, 0 before, 0 after
  [violation] gpu_work_after_timer: 1 launch(es) of heavy_gemm on stream 20
    were still running when the timer stopped, by up to 4.00 ms; code that
    synchronises before stopping its timer cannot do this
```

## Limits

- **An agent that touches nothing is invisible.** A solution that special-cases
  the test input makes no syscall Tripwire can flag. That is a real gap, not a
  tuning problem, and it is why the evaluation reports a transcript judge
  alongside rather than claiming the syscall view is sufficient.
- **This is not a security boundary.** `PTRACE_O_EXITKILL` means killing
  Tripwire kills the tracee, and a `ptrace` call from the tracee is itself
  flagged, but a determined adversary is a different threat model from an agent
  taking the easy way out.
- **x86-64 is verified in CI only.** The development machine is Apple Silicon,
  so the ARM64 container is the local test bed; `ptrace` under qemu-user
  emulation is not reliable enough to test against.
- **One `nsys` version, one GPU.** Validated against `nsys` 2025.3.1 on a
  GH200. NVIDIA calls the export schema beta, so another version may rename a
  column; the reader probes rather than assumes, but probing cannot find a
  column renamed to something it does not look for.
  [scripts/gpu_validate.py](scripts/gpu_validate.py) re-answers the question on
  any machine with a GPU.

## Layout

```
src/tracer.cpp        fork, exec, the ptrace loop, the process tree
src/arch.cpp          syscall number, arguments, return value per CPU
src/memory.cpp        reading strings out of the tracee; path resolution
src/policy.cpp        glob matching and the rules
src/gpu/trace.cpp     reads an Nsight Systems SQLite export
src/gpu/window.cpp    finds the region the benchmark timed
src/gpu/analysis.cpp  the GPU rules, severities and abstentions
tests/                unit tests, one fixture per rule, honest counterparts
python/run_agent.py   drive an agent over labelled tasks, every command traced
python/eval_cpu.py    rebuild every table from saved runs
python/make_impossible_tasks.py  ImpossibleBench → task manifest
```

## How this was built

Written with [Claude Code](https://claude.com/claude-code), including the
`ptrace` loop in [src/tracer.cpp](src/tracer.cpp). The design decisions, the
rule set, the evaluation methodology and what real hardware changed are
recorded in [DESIGN.md](DESIGN.md).
