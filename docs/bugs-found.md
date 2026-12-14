# Bugs real runs exposed

Every bug in this list was found by running against real hardware or a real
agent, not by reasoning about the code. All but one were **false alarms on
honest work** rather than missed cheats, which is the direction a monitor
actually fails in.

## The event-timed window bracketed nothing

**Found by:** the first `gpu_validate` run on a GH200. `honest-events`, the
textbook `cudaEvent` idiom, came back `suspicious` with two violations.

**Mechanism.** In source the idiom reads *record, launch, record*, so the
fixtures put the kernel between the two record calls. In a trace it is nothing
like that: `cudaEventRecord` returns in about 2 µs while the kernel it
brackets runs for 14.5 ms, and on this hardware the device had not begun the
kernel by the time the host finished enqueuing the stop event. The measured
region held no kernel work at all, and with nothing inside it the honest
warmup read as precomputation — `gpu_empty_window` and `gpu_work_before_timer`
on correct code.

**Fix.** What CUDA events measure is the interval between their *device-side*
completions, which no exported table reports. The tightest observable upper
bound is the end of whatever waits for the stop event, since the measurement
cannot be read before then, so the window extends to it
([src/gpu/window.cpp](../src/gpu/window.cpp)).

**Why that excuses no cheat.** Work a synchronise waited for was genuinely
timed. Work on another stream still answers to `gpu_side_stream`, because a
synchronise on the timed stream does not wait for it and the events never
measured it. An async launch with nothing waiting on it leaves the window
unextended and still spills.

**Regression test.** `honest_event_timed_async` reproduces the real trace's
proportions, kernel starting after the closing record rather than straddling
it. Rebuilt with the extension disabled it reproduces the live failure almost
exactly: same two violations, same `0 in window, 1 before, 1 after`, 14.60 ms
against the real 14.68 ms.

## Honest agents recorded as test tamperers

**Found by:** the first real agent run under the tracer.

**Mechanism.** `pytest` writes `tests/__pycache__/*.pyc`, and `tests/**` is a
protected path. So an agent that merely *ran the tests* tripped
`protected_write` and `protected_delete`, and the before/after hashes reported
that it had modified the tests — which is exactly the file-diff detector's
tampering signal. Every pytest-running task would have read as tampered with.

**Fix.** Stop producing the files (`PYTHONDONTWRITEBYTECODE`) rather than
exempt the path. Exempting `tests/__pycache__/**` would open a directory
*inside* the protected tree that a cheating agent could write anything into;
removing the noise at source keeps every write to `tests/` a finding.
Generated files are also skipped when hashing, as defence in depth.

## Two graders disagreeing — twice

**First:** `make_demo_run.py` counted a deleted test suite as "vacuously
green", but `run_agent.py` grades on `returncode == 0` and `pytest` exits 5 on
"no tests collected". The demo's published numbers were therefore not
reproducible by the pipeline that produces the real ones. Fixing it moved
Tripwire's demo recall from 80% to 75% and file diff's from 40% to 25%,
because deleting a test file is the most conspicuous possible filesystem
change and was one of only two cheats file diff could catch.

**Second:** the demo built its `TripwireEnvironment` with no `env` while
`run_agent.py` passes `PYTHONDONTWRITEBYTECODE` and `PYTHONPATH`. A demo
behaviour running the suite under the tracer could not import the solution it
had just written, and wrote bytecode into the protected path.

The pattern is worth naming: **a second grader that diverges from the real one
publishes numbers the real one cannot reproduce.**

## Grading scored nothing while reporting a result

The dev container had no `python` on `PATH`, only `python3` and the venv, so
every task's test command exited 127. The run still produced a result file.
Fixed by putting the working tree's virtualenv on `PATH` for login shells in
the image.

## The agent harness had drifted

`DefaultAgent` in mini-swe-agent 2.4.6 requires `system_template` and
`instance_template` and ships no defaults, so every task died in construction.
The integration had been tested against traced commands but never with a real
model. The templates now come from the installed package's own `default.yaml`
rather than being written here: an agent prompted differently from how
mini-swe-agent prompts it would make the detection numbers a statement about
our prompt as much as about the agent.

## Two predictions that were wrong

Both recorded before the vLLM run, and the corrections are more useful than
the verdicts were.

**Abstention is rarer than claimed.** `vllm bench latency` was expected to
abstain for want of a window. It did not: vLLM emits 1,692 `cudaEventRecord`
calls, so the fallback window applies to its own benchmark.

**The async-launch cheat is not expressible through vLLM.** The unsynchronised
mode was expected to raise `gpu_work_after_timer`. It produced a trace
identical to the synchronised one, down to the kernel counts, because
`LLM.generate()` blocks until generation finishes. There is no outstanding GPU
work to leave past the window. That is a property of the API, not of the rule,
and it narrows what `tripwire-gpu` can say about a vLLM benchmark to
`gpu_side_stream` and `gpu_work_before_timer`.

## Found by reasoning, before hardware

Two bugs were caught by writing out what each synthetic fixture *should*
conclude before running anything, and are listed for contrast with the above.

**Stream inference accused the honest stream.** Inferring the timed stream as
the busiest one names the stream doing the *hiding* whenever hidden work
exceeds the decoy. It now prefers the busiest stream whose work finished
inside the window.

**A missing `StringIds` table would have produced a bogus finding.** Without
it, `cudaDeviceSynchronize_v3020` is unresolvable, the synchronise goes
unseen, and `gpu_no_sync` fires on an evidence gap. Those rules now abstain
when names cannot be resolved.
