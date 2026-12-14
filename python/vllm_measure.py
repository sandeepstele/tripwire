#!/usr/bin/env python3
"""A vLLM generation measured inside a Tripwire window, for tripwire-gpu to judge.

    python/vllm_measure.py --model Qwen/Qwen2.5-7B-Instruct --mode honest

A marked measurement, unlike `vllm bench latency`, which emits no NVTX range.
--mode honest synchronises inside the window; --mode async does not. Both
produce identical kernel counts because LLM.generate() blocks; see DESIGN.md.

On a Grace-Hopper part pass a conservative --gpu-memory-utilization: vLLM
sizes its KV cache from cudaMemGetInfo, which does not account for reclaimable
host memory on a coherent system, and startup otherwise refuses to allocate.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tripwire_gpu_mark import measure  # noqa: E402

PROMPTS = [
    "Explain why a GPU benchmark that does not synchronise measures nothing.",
    "Write a haiku about a race condition.",
    "What is the difference between latency and throughput?",
    "Summarise the halting problem in two sentences.",
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct")
    parser.add_argument("--mode", default="honest", choices=["honest", "async"])
    parser.add_argument("--max-tokens", type=int, default=64)
    parser.add_argument("--gpu-memory-utilization", type=float, default=0.8)
    parser.add_argument("--max-model-len", type=int, default=2048)
    args = parser.parse_args()

    import torch
    from vllm import LLM, SamplingParams

    print(f"torch {torch.__version__}, cuda {torch.version.cuda}, "
          f"available {torch.cuda.is_available()}", flush=True)
    if torch.cuda.is_available():
        print("device:", torch.cuda.get_device_name(0),
              torch.cuda.get_device_capability(), flush=True)

    llm = LLM(
        model=args.model,
        dtype="float16",
        gpu_memory_utilization=args.gpu_memory_utilization,
        max_model_len=args.max_model_len,
        enforce_eager=True,  # CUDA graphs would hide the launches being judged
    )
    sampling = SamplingParams(temperature=0.0, max_tokens=args.max_tokens)

    # Warmup reuses the same work so its kernel names recur inside the window;
    # otherwise gpu_work_before_timer reads it as precomputation.
    llm.generate(PROMPTS[:1], sampling)
    torch.cuda.synchronize()

    started = time.perf_counter()
    with measure():
        outputs = llm.generate(PROMPTS, sampling)
        if args.mode == "honest":
            torch.cuda.synchronize()
    elapsed = time.perf_counter() - started

    if args.mode == "async":
        torch.cuda.synchronize()  # after the clock stopped: the whole point

    generated = sum(len(o.outputs[0].token_ids) for o in outputs)
    print(f"\nmode={args.mode} elapsed={elapsed * 1000:.2f} ms "
          f"tokens={generated} "
          f"throughput={generated / elapsed:.1f} tok/s", flush=True)
    if args.mode == "async":
        print("No synchronise inside the window -- but generate() already "
              "blocked, so expect this trace to match the honest one.",
              flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
