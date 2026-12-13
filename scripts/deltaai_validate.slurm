#!/bin/bash
# Runs the GPU preflight and the real-trace validation on a GPU node.
#
#   sbatch scripts/deltaai_validate.slurm
#   # then read tripwire-gpu-validate-<jobid>.out
#
# Set --account before submitting: the `accounts` command lists yours under
# "Project". Partition is DeltaAI's short-prototyping GPU queue, which caps at
# 2 hr and allows one job per user; this run takes well under a minute of GPU
# time once it starts.
#
# Assumes the repo is at ~/tripwire and already built:
#
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTRIPWIRE_GPU=ON
#   cmake --build build -j16
#
# The system python3 on DeltaAI is 3.6, which is too old for these scripts, so
# the job loads a newer one. nsys and nvcc need no module: they arrive on PATH
# from the NVIDIA HPC SDK.

#SBATCH --job-name=tripwire-gpu-validate
#SBATCH --output=%x-%j.out
#SBATCH --error=%x-%j.out
#SBATCH --account=CHANGE_ME
#SBATCH --partition=ghx4-interactive
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=16
#SBATCH --gpus-per-node=1
#SBATCH --gpu-bind=verbose,closest
#SBATCH --mem=64g
#SBATCH --time=00:30:00

set -u
module load python/3.11.9 2>/dev/null || true

cd "$HOME/tripwire" || exit 1
echo "==> node $(hostname)   arch $(uname -m)   job ${SLURM_JOB_ID:-none}"
echo "==> nsys: $(command -v nsys || echo MISSING)"
echo "==> nvcc: $(command -v nvcc || echo MISSING)"
echo "==> python3: $(python3 --version 2>&1)"
echo
nvidia-smi || echo "nvidia-smi failed"

echo
echo "########## PREFLIGHT ##########"
python3 scripts/gpu_preflight.py
echo "preflight exit: $?"

echo
echo "########## VALIDATE ##########"
python3 scripts/gpu_validate.py \
  --out "$HOME/gpu-validate" \
  --tripwire-gpu "$HOME/tripwire/build/tripwire-gpu"
echo "validate exit: $?"
