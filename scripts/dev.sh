#!/usr/bin/env bash
# Open a shell in the dev container, or run a command in it.
#
#   ./scripts/dev.sh                      interactive shell
#   ./scripts/dev.sh ./scripts/build.sh   run one command and exit
#
# The two security flags are not optional. Docker's default seccomp profile
# blocks the ptrace syscall outright, and SYS_PTRACE is what allows attaching
# to another process, so without them Tripwire cannot start at all.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="tripwire-dev"

if ! docker image inspect "$image" >/dev/null 2>&1; then
  echo "building $image ..." >&2
  docker build -t "$image" "$repo"
fi

args=(
  --rm
  --cap-add=SYS_PTRACE
  --security-opt seccomp=unconfined
  -v "$repo:/work"
  -w /work
)
if [ -t 0 ]; then args+=(-it); fi

if [ "$#" -eq 0 ]; then
  exec docker run "${args[@]}" "$image" /bin/bash
fi
exec docker run "${args[@]}" "$image" "$@"
