#!/bin/bash
# Runs the GPU preflight on a GPU compute node.
#
#   sbatch scripts/preflight.slurm
#   # then read tripwire-preflight-<jobid>.out
#
# One line below must be edited before this will run: --account. Find it with:
#
#   accounts            # your account names, under "Project"
#   sinfo -s            # partition names, availability and time limits
#
# Partition is set for NCSA DeltaAI, whose two GPU queues are ghx4 and
# ghx4-interactive. The interactive one is the right home for this: 2 hr cap,
# meant for short prototyping, and the shorter queue wait matters more here
# than its 2.0 charge factor, since this asks one question and takes about a
# minute of GPU time. Only one job per user may sit in it at a time.
#
# A full DeltaAI node is 4 GPUs, 288 CPU cores and ~440 GB RAM, so one GPU is
# about 72 cores and ~110 GB. The request below is deliberately well under
# that.
#
# This script finds gpu_preflight.py next to itself, so uploading just the two
# files into your home directory is enough:
#
#   scp scripts/gpu_preflight.py scripts/preflight.slurm \
#       USER@dtai-login.delta.ncsa.illinois.edu:~/
#
# SSH key pairs are disabled on DeltaAI for general use, so that scp will ask
# for your NCSA password and Duo. If the client gives up before prompting, add
#   -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive,password

#SBATCH --job-name=tripwire-preflight
#SBATCH --output=tripwire-preflight-%j.out
#SBATCH --error=tripwire-preflight-%j.out
#SBATCH --account=CHANGE_ME
#SBATCH --partition=ghx4-interactive
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=16
#SBATCH --gpus-per-node=1
#SBATCH --gpu-bind=verbose,closest
#SBATCH --mem=64g
#SBATCH --time=00:20:00

set -u

echo "==> node: $(hostname)   job: ${SLURM_JOB_ID:-none}"
echo "==> date: $(date -Is)"

# `module` is a shell function the site defines, not a binary, so check for it
# with `type` rather than `command -v`.
if type module >/dev/null 2>&1; then
  # `module reset` gives the site's default set rather than whatever the login
  # shell happened to have, so the job is reproducible.
  module reset 2>/dev/null || true

  # Module names differ between sites and change over time. Each load is tried
  # and its failure ignored; `module list` then records what actually loaded, so
  # the output says what the numbers were produced with.
  for candidate in cuda nvhpc nsight-systems nsight_systems cmake gcc; do
    module load "$candidate" 2>/dev/null || echo "    (no module '$candidate')"
  done
  echo "==> modules loaded:"
  module list 2>&1 || true
else
  echo "==> no module system here; using whatever is on PATH"
fi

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

# Find gpu_preflight.py whether this script sits in a checkout of the repo or
# was uploaded on its own next to it. DeltaAI disables SSH key pairs, so the
# usual way to get two files there is one scp into the home directory, and a
# path that assumed a repo layout would break exactly then.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
preflight=""
for candidate in \
  "$here/gpu_preflight.py" \
  "$here/../scripts/gpu_preflight.py" \
  "$PWD/gpu_preflight.py" \
  "$PWD/scripts/gpu_preflight.py"
do
  if [ -f "$candidate" ]; then
    preflight="$candidate"
    break
  fi
done

if [ -z "$preflight" ]; then
  echo "ERROR: cannot find gpu_preflight.py."
  echo "       Put it next to this script, or run sbatch from the repo root."
  echo "       Looked in: $here and $PWD"
  exit 1
fi

echo
echo "==> running $preflight"
python3 "$preflight"
status=$?

echo
echo "==> preflight exited $status"
exit $status
