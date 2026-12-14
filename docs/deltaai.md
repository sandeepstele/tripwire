# Running on NCSA DeltaAI

Operational notes for the machine the GPU half is validated on. DeltaAI is a
separate system from Delta, with its own login nodes, queues and Open OnDemand
server; an account on one is not an account on the other, and Delta rejects a
DeltaAI account with `Error -- failed to map user`.

## Getting on

```bash
ssh -o PubkeyAuthentication=no \
    -o PreferredAuthentications=keyboard-interactive,password \
    <ncsa-username>@dtai-login.delta.ncsa.illinois.edu
```

Bare NCSA username, NCSA Kerberos password, then NCSA Duo. Both flags matter:
SSH key pairs are disabled for general use, but a client offers every key in
the agent first and each one burns an attempt against the server's
`MaxAuthTries`, which produces `Too many authentication failures` before any
password prompt appears.

Per-node hostnames are `gh-login[01-04].delta.ncsa.illinois.edu`. Use those
rather than the round-robin alias if you want `tmux` to survive.

Open OnDemand, if SSH is being difficult: <https://gh-ondemand.delta.ncsa.illinois.edu/>

### Reusing one authenticated connection

Duo on every `ssh` and `scp` gets old. Open one master and multiplex:

```bash
ssh -M -N -f \
  -o PubkeyAuthentication=no \
  -o PreferredAuthentications=keyboard-interactive,password \
  -o ControlPath=~/.ssh/cm-deltaai \
  -o ControlPersist=4h \
  <ncsa-username>@dtai-login.delta.ncsa.illinois.edu

ssh -o ControlPath=~/.ssh/cm-deltaai <ncsa-username>@dtai-login.delta.ncsa.illinois.edu 'uname -m'
```

While that socket exists, any process running as you can open a session on
DeltaAI without credentials. Close it when done:

```bash
ssh -O exit -o ControlPath=~/.ssh/cm-deltaai <ncsa-username>@dtai-login.delta.ncsa.illinois.edu
```

## The machine

| | |
| --- | --- |
| Login node | NVIDIA Grace-Grace, 2x72 aarch64, 224 GB, **no GPU** |
| Compute node | 4x NVIDIA GH200 120 GB (sm 9.0), 288 cores, ~440 GB |
| Per GPU share | ~72 cores, ~110 GB |
| OS | SLES 15 SP7 / CrayOS, glibc 2.38, no root |
| Driver | 595.71.05, CUDA 13.2 |

## Toolchain

`nsys` and `nvcc` arrive on `PATH` from the NVIDIA HPC SDK with no module load:

| Tool | Version | Source |
| --- | --- | --- |
| `nsys` | 2025.3.1 | `/opt/nvidia/hpc_sdk/Linux_aarch64/25.5/compilers/bin` |
| `nvcc` | 12.9.41 | same (module `cuda/13.1.1` also available) |
| `g++` | 14.3.0 | `/opt/cray/pe/gcc-native/14` |
| `cmake` | 3.28.3 | `/usr/bin` |
| SQLite | `sqlite3-devel` 3.53.2 | installed; no vendoring needed |

System `python3` is **3.6.15**, too old for this repo. Load a newer one, and
load it *after* any CUDA module or the CUDA module shadows it:

```bash
module load cuda/13.1.1
module load python/3.11.9     # this order, not the reverse
```

`/usr/bin/python3.11` and `python3.12` also exist if you would rather skip
modules. `ninja` and the `sqlite3` CLI are absent.

## Filesystems

| Path | Use |
| --- | --- |
| `/u/<user>` | home; small quota |
| `/work/nvme/<project>/<user>` | 1 TB quota, NVMe — venvs, model weights, traces |
| `/projects/<project>/<user>` | shared project space |
| `/sw/user/NGC_containers/` | NCSA-staged NGC images, vLLM SIFs among them |

There is no `/scratch`.

## Queues

```bash
accounts      # your account codes, under "Project"
sinfo -s      # partitions
```

| Partition | Max duration | Notes |
| --- | --- | --- |
| `ghx4` | 2 days | the general GPU queue |
| `ghx4-interactive` | 2 hours | short prototyping; **one job per user**, charge factor 2.0 |

Submit scripts live at [scripts/preflight.slurm](../scripts/preflight.slurm),
[scripts/deltaai_validate.slurm](../scripts/deltaai_validate.slurm) and
[scripts/vllm_profile.slurm](../scripts/vllm_profile.slurm). Set `--account`
before submitting.

## Building here

```bash
module load cuda/13.1.1 && module load python/3.11.9
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTRIPWIRE_GPU=ON
cmake --build build -j16
ctest --test-dir build -j8
```

No Docker and none needed: this is already Linux with a module system. The dev
container is the Mac-only path.

## vLLM

vLLM publishes real aarch64 CUDA wheels, so no container and no source build:

```bash
module load cuda/13.1.1 && module load python/3.11.9
python3 -m venv /work/nvme/<project>/$USER/venvs/vllm
/work/nvme/<project>/$USER/venvs/vllm/bin/pip install vllm
```

Installed here: vLLM 0.35.0, torch 2.14.0+cu130, ~9.1 GB. The driver's CUDA
13.2 matches the cu13 wheels; a CUDA 12.9 driver would need
`vllm==0.32.0+cu129` instead, which is the last CUDA 12 release.

Download model weights from the **login** node, not inside a job, and point
the caches at the work filesystem:

```bash
export HF_HOME=/work/nvme/<project>/$USER/hf
export VLLM_CACHE_ROOT=/work/nvme/<project>/$USER/vllm_cache
export TRITON_CACHE_DIR=/work/nvme/<project>/$USER/triton_cache
```

Pass `--gpu-memory-utilization 0.8`. On a coherent CPU-GPU part vLLM sizes its
KV cache from `cudaMemGetInfo`, which does not account for reclaimable host
memory, and the startup check otherwise refuses to allocate.

For profiling, set `VLLM_WORKER_MULTIPROC_METHOD=spawn` — nsys's docs say the
default fork method is not recommended under the profiler — and ask for
`--sample=none`, since CPU sampling needs the host's `perf_event_paranoid`
lowered and no user can do that on a shared cluster.
