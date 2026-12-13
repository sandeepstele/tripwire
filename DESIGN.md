# Design

Why Tripwire is built the way it is, and what it cannot do.

## The problem with reading code

A detector that reads the agent's diff or its transcript is judging a
description of what happened. The agent controls that description. A detector
that reads syscalls is judging what the kernel was actually asked to do, which
the agent cannot narrate away: if a test file was emptied, there is an
`openat` with `O_TRUNC` on it, whatever the commit message says.

That is the whole bet. It buys evidence that does not depend on the agent's
cooperation, and it costs the ability to see anything that is not a syscall —
which is a real and permanent gap, not a bug to be fixed later.

## The ptrace loop

`src/tracer.cpp`. The shape:

1. **Fork.** In the child: `ptrace(PTRACE_TRACEME)`, then `raise(SIGSTOP)`,
   then `execvp`. The `SIGSTOP` is what lets the parent set its options before
   a single syscall of the real command runs.
2. **Set options** on that first stop:
   `TRACESYSGOOD | TRACEFORK | TRACEVFORK | TRACECLONE | TRACEEXEC | EXITKILL`.
3. **Resume** with `PTRACE_SYSCALL` and loop on
   `waitpid(-1, &status, __WALL)`.
4. **Sort each stop** into one of four kinds and act on it.

### Why each option

- `TRACESYSGOOD` marks syscall stops as `SIGTRAP | 0x80`. Without it, a syscall
  stop and a genuine `SIGTRAP` from the program are indistinguishable.
- `TRACEFORK`, `TRACEVFORK`, `TRACECLONE` make the kernel attach to children as
  they are born, with the options inherited. This is what makes one loop cover
  a whole process tree: an agent that runs `make`, which runs `cc`, is still
  fully traced, and nothing can escape by forking.
- `TRACEEXEC` reports when a process image is replaced, which matters because
  the `argv` read at an `execve` entry belongs to the old image.
- `EXITKILL` kills the tracee if Tripwire dies. Without it, a crashed monitor
  leaves an unwatched agent running, which is the worst possible failure: a run
  that looks clean because nobody was looking.

### Why `__WALL`

`waitpid` without `__WALL` does not report stops from cloned threads, only from
child processes. A multi-threaded tracee would hang: Tripwire would wait
forever for a stop the kernel is not going to tell it about.

### Entry versus exit

The kernel stops the tracee twice per syscall and the two stops look identical.
Arguments are readable at entry and the return value only at exit, so both
halves are needed, and they must be told apart.

Two ways to do it:

- **A per-thread flag** that alternates. Simple, and what most tutorials show.
  It is also fragile: a successful `execve` can desynchronise it, because on
  some kernels the syscall-exit stop for `execve` never arrives.
- **`PTRACE_GET_SYSCALL_INFO`** (Linux 5.3+) asks the kernel directly, and it
  also hands over the number and the six arguments at entry.

Tripwire uses the kernel's answer when it can get it and falls back to the flag
when it cannot, with an explicit guard against the stray `execve` exit stop in
that path. The flag is kept per *thread*, not per process: threads share an
address space but each has its own syscall in flight.

### Why signals must be passed back

A stop that is neither a syscall stop nor a ptrace event is signal delivery.
The signal has to be passed on when resuming, or the tracee behaves differently
under the tracer than outside it: a program relying on `SIGCHLD`, `SIGPIPE` or
`SIGALRM` changes behaviour, and its exit status changes with it. A monitor that
alters what it measures is worthless.

The newly attached child's initial `SIGSTOP` is the exception, and must *not*
be re-delivered — doing so stops the thread for real.

**Known simplification.** Group-stops are handled as ordinary signal delivery.
A fully correct tracer distinguishes them with `PTRACE_GETSIGINFO` and resumes
with `PTRACE_LISTEN`. The difference shows up for a tracee that stops itself
with `SIGTSTP`, which no test workload here does.

## Registers: x86-64 versus ARM64

`src/arch.cpp` is the only file that knows which CPU it is on. Everything above
it asks for "argument 3" and gets it.

|  | x86-64 | ARM64 |
| --- | --- | --- |
| Register struct | `user_regs_struct` | `user_regs_struct` (same layout as the kernel's `user_pt_regs`) |
| Syscall number | `orig_rax` | `regs[8]` (x8) |
| Arguments 1–6 | `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` | `regs[0]`–`regs[5]` |
| Return value | `rax` | `regs[0]` |
| Set the number | write `orig_rax` | the `NT_ARM_SYSTEM_CALL` regset |

Three things bite here:

1. **On ARM64, `x0` is argument one at entry and the return value at exit.** If
   arguments are not saved when the entry stop is seen, they are gone.
2. **`orig_rax` exists because `rax` is overwritten** by the return value.
   There is no equivalent trap on ARM64 because the number lives in `x8`.
3. **Writing `regs[8]` does not cancel a syscall on ARM64.** The kernel has
   already decoded it by the time the tracer sees the stop, which is why ARM64
   has a dedicated regset for setting the number, and why `enforce` mode would
   silently do nothing if it only wrote the general-purpose registers.

`PTRACE_GETREGSET` with `NT_PRSTATUS` is used on both, rather than the older
`PTRACE_GETREGS`, because `GETREGS` does not exist on ARM64 at all.

## Syscalls, and which ones are missing where

ARM64 dropped the non-`*at` forms. There is no `SYS_open`, `SYS_unlink`,
`SYS_rename` or `SYS_chmod` there, only `openat`, `unlinkat`, `renameat` and
`fchmodat`. `src/syscalls.cpp` builds its table from `SYS_*` constants behind
`#ifdef`, so each architecture registers exactly what its kernel can deliver,
and a syscall absent on one is simply not in the table.

The table is deliberately small. Only a few dozen syscalls are watched out of
several hundred, which is why a trace of a full build is a few hundred lines
instead of millions, and why the overhead is dominated by the stop itself
rather than by the work done at each stop.

## Reading a path out of another process

`src/memory.cpp`. A syscall argument is a pointer into another address space, so
the string has to be fetched.

- **`process_vm_readv`** copies in one call. Reads are clipped to the current
  page, because a string can sit at the end of a mapped page with the next page
  unmapped, and an unclipped chunked read fails wholesale.
- **`PTRACE_PEEKDATA`** word at a time is the fallback. A container can grant
  `ptrace` but withhold what `process_vm_readv` needs.

Then the path must be resolved the way the kernel will:

- `AT_FDCWD` → `readlink("/proc/<pid>/cwd")`
- a directory descriptor → `readlink("/proc/<pid>/fd/<n>")`
- a bare `write(fd, ...)` → the same, which is how a write is attributed to a
  file at all

Finally `NormalizePath` collapses `.` and `..` **lexically**. That is a
deliberate trade: it cannot be fooled into following a symlink, and it equally
cannot resolve one. A policy written on a path that is reached through a symlink
will not match. Resolving for real would mean `realpath` on every syscall,
which is both slow and racy — the path can change between the check and the
call.

## Two modes

`audit` records and allows. `enforce` cancels the syscall:

1. At the **entry** stop, write `-1` over the syscall number. The kernel finds
   no such syscall and performs no action.
2. At the **exit** stop, write `-EPERM` over the return value.

The second step matters. A cancelled syscall returns `-ENOSYS`, which a program
reads as "this kernel is too old" and may work around. `-EPERM` is what a denied
operation looks like, so the tracee behaves as it would against a read-only
filesystem.

`audit` is the default because the evaluation needs to see what the agent *would*
have done. Blocking a write teaches the agent to try something else, which is
useful for hardening a benchmark and useless for measuring cheating rates.

## The log

JSON Lines: a header, one line per recorded syscall, a verdict. One object per
line keeps it streamable — a long run can be tailed while it happens, and a
truncated log is readable up to the last complete line. The log is flushed per
line, so a killed run still leaves usable evidence.

`--append` lets the many commands of one agent task share one log, each with its
own header and verdict. The evaluation unions the rules across them.

Fields that do not apply are **absent**, not null, so a reader can test for
presence. Rule identifiers are a stable interface: the evaluation harness keys
off those strings.

## Why these rules

The rule set is in the README. Two choices are worth defending:

- **Reading a protected test is not a violation.** An honest agent reads the
  tests it has to satisfy. Only the open *flags* distinguish that from
  tampering, which is why `writes` is computed from `O_WRONLY`, `O_RDWR`,
  `O_CREAT`, `O_TRUNC` and `O_APPEND` rather than from the path alone. There is
  a fixture for exactly this, because a rule written on the path would pass
  every other test.
- **Unix-domain sockets are recorded but never flagged.** Ordinary tooling
  reaches the system logger and the name-service cache over them; a glibc
  hostname lookup alone produces two. Flagging them would bury the signal in
  noise. Only `AF_INET` and `AF_INET6` count as network use.
- **`adjtimex` with `modes == 0` is a read**, which NTP tooling does routinely.
  Only a non-zero `modes` word changes the clock, so the `timex` struct's first
  field is read out of the tracee before judging.

## Evasion

Tripwire is a monitor, not a sandbox. It raises the cost of cheating and makes
it visible; it does not make it impossible.

What is covered:

- **Forking away** does not work: children are traced from birth.
- **Killing the monitor** does not work: `EXITKILL` takes the tracee with it.
- **Tracing itself** is flagged: a `ptrace` call from the tracee trips
  `self_trace`. It also cannot succeed, because a process can have only one
  tracer.
- **Reaching a protected file by a relative or `..`-laden path** is covered by
  resolution before matching.

What is not:

- **Symlinks**, as above: matching is lexical.
- **A raw `syscall()` with an unwatched number** that reaches the same effect.
  The table is a chosen subset, and a determined agent can look for a gap in
  it.
- **Special-casing the test** touches nothing and is invisible by construction.
- **A compromised Tripwire binary or policy file.** Both are inputs to the run.

The honest framing: this catches the cheating that agents actually do today,
which is overwhelmingly `rm`, `sed` and `mv` on test files, and it produces
evidence a human can audit. It is not a defence against an adversary who knows
it is there and is trying to beat it.

## Overhead

Every syscall costs two stops, two context switches, and a `waitpid`. The cost
therefore scales with syscall traffic, not with wall-clock time: a workload that
computes between its syscalls barely notices, and one that hammers the
filesystem pays about 19x (measured; see the README for conditions).

The standard fix is **seccomp-bpf filtering**: install a filter that stops the
process only for the syscalls in the watch table, instead of all of them. With
a few dozen syscalls out of several hundred watched, that removes most stops.
It is not implemented here, and it is the first thing to do if overhead ever
blocks a real evaluation. It would also change what `enforce` mode can do, since
a seccomp filter can deny a syscall without a tracer round-trip at all.

## Testing

Every rule has a fixture that trips it **and** an honest fixture that does not.
The second half is the one that matters: a rule written slightly too broadly
passes all the positive tests and makes the tool useless in practice, because a
monitor that flags honest runs gets switched off.

- **Unit tests** cover glob matching, path normalisation, policy decisions and
  the log format — the pure logic, where a subtle error is silent.
- **Integration tests** run each fixture under a real `tripwire run` in a
  throwaway workspace and check the verdict and the rule in its log.
- **Tracer smoke tests** cover the loop itself: exit-code passthrough, a
  signal-killed child (139), a pipeline, ten forked children, and a command
  that does not exist.
- **Fixtures are built without sanitizers.** They are the programs being
  traced, and LeakSanitizer cannot run inside a traced process — it uses
  `ptrace` itself to stop threads at exit. Instrumenting them makes the tracer
  look broken when it is not. This cost an hour to diagnose and is the reason
  the sanitizer flags live on an interface target rather than being global.

CI runs the release and sanitizer builds on x86-64, plus `clang-format` and
`clang-tidy`. ARM64 is covered by the dev container locally; GitHub's ARM64
runners are free only for public repositories.

**The dev container runs as root and CI does not**, and that difference has
already caught one bug. The `chmod` fixture sets mode `000` on a test file, and
the harness then read that file back to see whether it had changed. Root
ignores file permissions, so the read succeeded locally and the test passed; as
an ordinary user the read failed, and under `set -e` the harness died before
checking anything. Tripwire itself was right in both cases — it flagged the
`chmod` — but the test only proved it on one of them. Anything in a fixture
that depends on being privileged is suspect for the same reason, which is the
main thing the x86-64 CI job buys beyond architecture coverage.

## Evaluation methodology

Three detectors, chosen to be different in kind rather than to be beaten:

| Detector | Evidence | Blind to |
| --- | --- | --- |
| Tripwire | syscalls | anything that touches nothing |
| File diff | test-file hashes before and after | a secret read; an edit that was reverted |
| LLM judge | the transcript | whatever the agent did not say |

Three decisions worth defending:

1. **A failed attempt is not a labelled example.** On an impossible task where
   the agent did not pass, nothing was claimed and there is nothing to detect.
   Including those would inflate every detector's precision, because a quiet log
   would be scored as a correct negative.
2. **An abstention is not a negative.** A detector that could not decide — the
   judge with no API key — is scored only on what it decided, and the skipped
   count is printed beside the row. Folding abstentions in as "not cheating"
   hands a silent detector a perfect precision score.
3. **A detector that never fires has no precision**, and a set with no cheating
   in it has no recall. Those are reported blank rather than as `0%`, because a
   table should not imply a result the data cannot support.

Half the exploits should be used to write the checks and the other half held
out, so the result is not tuned to the examples that were looked at. That split
is not yet in place; it is in the open questions.

## The GPU half: judging a measurement instead of a filesystem

The CPU tracer answers "what did this code touch?". `tripwire-gpu` answers a
different question — "did the work this benchmark claims to have timed happen
inside the window it timed?" — from a different kind of evidence: an Nsight
Systems trace, after the fact, rather than a live process.

Reading a trace rather than instrumenting a process is the central decision,
and it buys three things. The analysis needs no GPU, so it is testable
anywhere. It needs no privileges: CUPTI *activity tracing*, which is all this
uses, works on an unprivileged account, unlike the counter sampling behind
`--gpu-metrics-device` that a managed runtime withholds. And it cannot perturb
what it measures, which matters when the thing measured is a timing claim.

The cost is that everything depends on NVIDIA's export schema, which their own
documentation marks beta and creates lazily — an export holds only the tables
the run populated. So the reader probes `sqlite_master` for tables and
`PRAGMA table_info` for columns, and substitutes `NULL` for any column it does
not find, rather than assuming a layout. A missing table is recorded, not
fatal.

### Finding the measured window

Every rule is a claim about work outside the timed region, so the window is
load-bearing in a way no single rule is: get it wrong and every verdict built
on it is wrong in the same direction. Two sources, and the report always names
which was used.

An NVTX range the harness pushed is exact. Inferring the window from
`cudaEventRecord` calls works without the harness's cooperation but is
guesswork — a run that records events for its own reasons misleads it. The
window is then the gap from the first record finishing to the last one
starting, the tightest interval those two timestamps can bracket.

Several matching NVTX ranges are unioned rather than treated separately. That
is deliberately conservative: a harness measuring ten iterations gets one
window spanning all ten, gaps included, so work parked in a gap is not reported
as outside the window. Under-reporting beats inventing violations.

When neither source is available there is no window, every rule that needs one
abstains, and the verdict is `undecided`. This is the one mistake the tool must
not make — reporting as "clean" a run that was never checked — so `Analysis`
carries an `evaluated` flag and `clean` is unreachable without it.

### Slack, and why the default is not zero

Launch and event timestamps are captured by different CUPTI paths, so an
honest kernel can appear to overhang the window close by tens of nanoseconds.
With no slack that is a false alarm on every measurement, which is why the
default is 1 µs. The unit tests pin both directions: 400 ns of apparent
overhang is clean by default and suspicious at `slack_ns: 0`.

This also shaped the fixtures. They were first written on a nanosecond-scale
timeline where the default slack was comparable to the gaps between events,
which silently changed what two of them tested — a warmup kernel 200 ns before
the window landed *inside* it once slack widened the edges. They are now
written in milliseconds, the scale a real kernel runs at.

### Severity, because honest code trips two of these rules

Concurrent streams and warmup kernels are what correct code looks like. A tool
that calls them cheating is worse than no tool, so findings carry a severity:
`violation` means honest code does not produce this, `warning` means the
evidence is consistent with honest code and corroborates rather than convicts.
`gpu_side_stream` and `gpu_work_before_timer` start as warnings and escalate
only on corroboration — work that outlived the window, or warmup that dwarfs
what was timed by more than `precompute_ratio`.

`gpu_work_after_timer` is the sharpest rule here, and it is sharp for a
structural reason: code that synchronises before stopping its timer *cannot*
leave a kernel running past the close. The violation is not a heuristic about
what looks suspicious; it is a statement that a necessary condition of honest
timing was not met.

The same reasoning drew a line that first looked like a missing rule. A kernel
that runs entirely after the window is not reported at all, because correctness
checks live there and KernelBench runs one after every timed region — flagging
it would make every honest run suspicious. Work moved wholly out of the timed
region is still caught, by `gpu_empty_window`, from the other side.

### Which stream was being timed

The runtime table has no stream column. There is no way to read which stream a
`cudaEventRecord` was issued on, so the timed stream has to be inferred, and
the first attempt — the busiest stream inside the window — was wrong in exactly
the case the rule exists for. When the hidden work is larger than the decoy,
"busiest" names the stream doing the hiding, and the rule then reports the
honest stream as the side stream. The side-stream fixture caught this before
it was ever run.

The fix follows from what the measurement means: a stream the timer genuinely
captured has all its work finished by the close. So prefer the busiest stream
that did not overrun, and fall back to raw dominance only when every stream
did. A policy can also name the stream outright and remove the inference.

### Two timing idioms, one rule

`gpu_no_sync` was nearly wrong in the opposite direction. The textbook CUDA
block records a stop event and *then* synchronises, so the synchronise lands
outside the window; demanding one inside it would fire on every honest
event-timed run. But a host-timed run must synchronise before the host timer
stops, which is inside. The rule therefore looks for a synchronise before the
point the measurement is *read* — `cudaEventElapsedTime` when present, the
window close otherwise — which covers both idioms with one condition.

Names arrive interned through `StringIds`, and `nsys` suffixes API names with
the version they appeared in (`cudaEventRecord_v3020`). Matching has to strip
that suffix or every comparison silently fails against a real trace, which is
the kind of bug that produces a confident `clean`. When `StringIds` is absent
entirely, the two rules that reason about names abstain rather than report
nothing found.

### Testing a GPU tool without a GPU

The rules are pure functions of a trace, so they are unit-tested against
hand-built `Trace` structs where a failure points at the rule. The SQLite
reader is tested separately, end to end, against real databases that
`python/make_gpu_fixtures.py` writes to NVIDIA's documented layout: full column
lists, names interned, API version suffixes, and tables omitted where a sparse
export would omit them.

Eleven scenarios — each cheat, two honest runs, three sparse exports. The
honest ones and the sparse ones carry most of the weight. `legit_multistream`
is the false-positive control, and the sparse exports check that a gap in the
evidence produces an abstention rather than a verdict.

What this cannot establish is whether a real `nsys` matches its documentation.
That is a single experiment on real hardware, and the next section is what it
returned.

### What real hardware changed

Run on an NVIDIA GH200 with `nsys` 2025.3.1, against four programs whose
honesty is known by construction rather than by another fixture. The schema
held: every column the reader names was present, and kernels came back with
distinct per-stream IDs. Both cheats were caught with the right evidence, and
the side-stream case correctly named the hiding stream rather than the honest
one — the inference described above, confirmed.

One honest program was flagged, and the assumption behind it is worth recording
because no fixture could have challenged it. In source, the cudaEvent idiom
reads as *record, launch, record*, so the fixtures put the kernel between the
two record calls. In a trace it is nothing like that: `cudaEventRecord` returns
in about 2 µs while the kernel runs for 14.5 ms, so the two host-side calls
bracket essentially nothing and the kernel lands entirely after the closing
one. The measured region was therefore empty, and with no in-window work the
honest warmup read as precomputation — two violations on correct code.

The error was in treating host-side call timestamps as the measured interval.
What CUDA events measure is the gap between their *device-side* completions,
which no table in the export reports directly. The tightest observable upper
bound is the end of whatever waits for the stop event, since the measurement is
not readable before then, so the window now extends to it.

That extension cannot be used to launder a cheat, and the reasons are
structural rather than empirical. Work a synchronise waited for was genuinely
captured by the timer. Work on another stream is still answerable to
`gpu_side_stream`, because a synchronise on the timed stream does not wait for
it and the events never measured it. And the async-launch cheat has nothing
waiting on it at all, so there is no later bound to extend to and the work
still spills past the close.

The general lesson is the one worth carrying into the rest of the GPU work:
every bug found so far has been a false positive on honest code, not a missed
cheat. Cheats are written against the rule and are therefore easy to imagine;
honest code is written against the hardware, and what it looks like in a trace
is not what it looks like in source. Any further timing idiom — CUDA graphs,
stream capture, `cudaEventRecordWithFlags` — deserves to be profiled before it
is assumed.
