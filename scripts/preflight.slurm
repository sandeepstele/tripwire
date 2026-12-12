#!/bin/bash
# Runs the GPU preflight on a GPU compute node.
#
#   sbatch scripts/preflight.slurm
#   # then read tripwire-preflight-<jobid>.out
#
# Two lines below must be edited before this will run: --account and
# --partition. Find them with:
#
#   accounts            # on NCSA Delta: your account names and balances
#   sinfo -s            # partition names, availability and time limits
#
# On Delta the GPU partitions are named by device and count, e.g. gpuA100x4,
# gpuA40x4, gpuA100x8, gpuH200x8. Any single-GPU partition is enough here:
# this asks one question and takes about a minute of GPU time.

#SBATCH --job-name=tripwire-preflight
#SBATCH --output=tripwire-preflight-%j.out
#SBATCH --error=tripwire-preflight-%j.out
#SBATCH --account=CHANGE_ME
#SBATCH --partition=CHANGE_ME
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --gpus-per-node=1
#SBATCH --mem=32g
#SBATCH --time=00:20:00

set -u

echo "==> node: $(hostname)   job: ${SLURM_JOB_ID:-none}"
echo "==> date: $(date -Is)"

# `module reset` gives the site's default set rather than whatever the login
# shell happened to have, so the job is reproducible.
module reset 2>/dev/null || true

# The module names differ between sites and change over time. Each load is
# tried and the failure ignored, then `module list` records what actually
# loaded, so the output says what the numbers were produced with.
for candidate in cuda nvhpc cmake gcc; do
  module load "$candidate" 2>/dev/null || echo "    (no module '$candidate')"
done
module list 2>&1 || true

echo
echo "==> nsys on PATH: $(command -v nsys || echo 'NOT FOUND')"
echo "==> nvcc on PATH: $(command -v nvcc || echo 'NOT FOUND')"
echo

# If nsys is missing, it often ships inside the CUDA or NVHPC module rather
# than on PATH. Look for it before giving up.
if ! command -v nsys >/dev/null; then
  echo "==> searching for nsys under /sw and \$CUDA_HOME ..."
  found="$(find "${CUDA_HOME:-/usr/local/cuda}" /sw -maxdepth 6 -name nsys -type f 2>/dev/null | head -3)"
  if [ -n "$found" ]; then
    echo "$found"
    export PATH="$(dirname "$(echo "$found" | head -1)"):$PATH"
    echo "==> added to PATH: $(command -v nsys)"
  else
    echo "    not found; ask support which module provides Nsight Systems"
  fi
fi

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo
echo "==> running preflight from $repo"
python3 "$repo/scripts/gpu_preflight.py"
status=$?

echo
echo "==> preflight exited $status"
exit $status
