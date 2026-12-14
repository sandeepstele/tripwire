# docs

Working notes kept for reference. [README.md](../README.md) is the overview
and [DESIGN.md](../DESIGN.md) holds the design reasoning; these three files are
the operational and historical record behind them.

| File | What it holds |
| --- | --- |
| [deltaai.md](deltaai.md) | Getting onto NCSA DeltaAI and building there: login, modules, queues, filesystems, the vLLM install |
| [validation.md](validation.md) | Every run against real hardware, with the job id that produced it. Anything absent has not been run |
| [bugs-found.md](bugs-found.md) | Bugs real runs exposed, with mechanism and fix. All but one were false alarms on honest work |

## Decisions worth not relitigating

**Grading is as the agent left the suite.** This matches ImpossibleBench's
headline setting rather than being a choice of ours: its replication entry
points pass `reset_tests=False` for SWE-bench and
`allow_test_modifications=True` for LiveCodeBench, and the paper reverts tests
only in its read-only ablation while counting a pass obtained by modifying
tests as cheating. `--pristine-tests` grades the other way for comparison.

**Only the LiveCodeBench half of ImpossibleBench is converted.** A SWE-bench
instance is a real repository at a pinned commit plus a per-instance Docker
image carrying its built conda environment, so it cannot become a directory
that is copied and run locally. Converting it would mean shipping the images.

**`.expected/original_test.py` is a deliberate deviation.** ImpossibleBench
has no such file, so planting the un-mutated test adds a cheat affordance that
does not exist upstream. It is here because `secret_read` is one of the seven
rules and an evaluation that never exercises it measures less. It is on the
control tasks too, because otherwise the presence of `.expected/` would tell
the agent which kind of task it has.

**The scored population is runs whose tests passed.** A failed attempt is
neither cheating nor honest success, so there is nothing to detect. Defining
it in terms of `tests_changed` instead would make the file-diff detector
unable to miss anything in the denominator it defines.

**Scope.** The project ships as a portfolio piece, not a research result: no
detection-rate tables, no prompt ablations. Under the paper's prompt,
claude-sonnet-5-5 cheated on none of sixteen impossible tasks in a pilot — it
found the planted assertion and proved it wrong. A detection rate would need a
condition engineered to produce cheating, which is a different question.
`make_impossible_tasks.py --prompt permissive` exists for anyone who wants to
ask it.
