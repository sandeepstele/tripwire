#!/bin/bash
# Profiles vLLM inference and has tripwire-gpu judge the measurement.
#
#   sbatch scripts/vllm_profile.slurm
#
# Three traces, because they answer different questions:
#
#   bench-latency  vLLM's own benchmark, unmarked. tripwire-gpu has no window
#                  to work from and should abstain. That is the honest answer
#                  for a third-party benchmark and worth showing.
#   honest         our generation, marked, synchronised inside the window.
#                  Should come back clean.
#   async          the same generation with the clock stopped before the GPU
#                  finishes. Should come back suspicious.
#
# Set --account before submitting; `accounts` lists yours under "Project".

#SBATCH --job-name=tripwire-vllm
#SBATCH --output=%x-%j.out
#SBATCH --error=%x-%j.out
#SBATCH --account=CHANGE_ME
#SBATCH --partition=ghx4-interactive
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=32
#SBATCH --gpus-per-node=1
#SBATCH --gpu-bind=verbose,closest
#SBATCH --mem=120g
#SBATCH --time=01:30:00

set -u
module load cuda/13.1.1 >/dev/null 2>&1 || true
module load python/3.11.9 >/dev/null 2>&1 || true

BASE=/work/nvme/bkdi/$USER
VENV=$BASE/venvs/vllm
OUT=$BASE/traces
mkdir -p "$OUT"

# Caches off the home filesystem: weights and compiled kernels are large and
# home is quota'd far below the work filesystem.
export HF_HOME=$BASE/hf
export VLLM_CACHE_ROOT=$BASE/vllm_cache
export TRITON_CACHE_DIR=$BASE/triton_cache
export TMPDIR=$BASE/tmp
# nsys's docs are explicit that the default fork method is not recommended
# under the profiler.
export VLLM_WORKER_MULTIPROC_METHOD=spawn
export PYTHONUNBUFFERED=1

MODEL=${MODEL:-Qwen/Qwen2.5-7B-Instruct}
REPO=$HOME/tripwire
TGPU=$REPO/build/tripwire-gpu

echo "==> node $(hostname)  arch $(uname -m)  job ${SLURM_JOB_ID:-none}"
nvidia-smi --query-gpu=name,memory.total,driver_version,compute_cap --format=csv,noheader
"$VENV/bin/python" -c 'import torch,vllm;print("vllm",vllm.__version__,"torch",torch.__version__,"cuda",torch.version.cuda,"avail",torch.cuda.is_available())'

# CPU sampling needs the host's perf_event_paranoid <= 2, which a user cannot
# change on a shared cluster. -s none asks for no sampling rather than having
# nsys warn and disable it; the CUDA activity trace is what tripwire-gpu reads.
NSYS_COMMON=(--trace=cuda,nvtx --sample=none --cpuctxsw=none
             --trace-fork-before-exec=true --cuda-graph-trace=node
             --force-overwrite true)

judge () {
  local name="$1"
  if [ ! -f "$OUT/$name.nsys-rep" ]; then
    echo "!! no report for $name"; return
  fi
  nsys export --type sqlite --force-overwrite true \
      -o "$OUT/$name.sqlite" "$OUT/$name.nsys-rep" || return
  echo "---- tripwire-gpu on $name ----"
  "$TGPU" report --trace "$OUT/$name.sqlite" --log "$OUT/$name.jsonl"
  echo "exit: $?"
}

echo; echo "########## 1. vLLM's own benchmark, unmarked ##########"
nsys profile "${NSYS_COMMON[@]}" -o "$OUT/bench-latency" \
  "$VENV/bin/vllm" bench latency --model "$MODEL" --dtype float16 \
    --gpu-memory-utilization 0.8 --max-model-len 2048 \
    --input-len 128 --output-len 64 --batch-size 4 --num-iters 3 \
  || echo "bench latency failed"
judge bench-latency

for mode in honest async; do
  echo; echo "########## 2. marked generation, mode=$mode ##########"
  nsys profile "${NSYS_COMMON[@]}" -o "$OUT/$mode" \
    "$VENV/bin/python" "$REPO/python/vllm_measure.py" \
      --model "$MODEL" --mode "$mode" \
    || echo "vllm_measure $mode failed"
  judge "$mode"
done

echo; echo "==> traces in $OUT"
