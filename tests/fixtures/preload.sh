#!/usr/bin/env bash
# Execs with LD_PRELOAD set, the way a timing function would be replaced.
# The library does not exist, so the loader complains and carries on; the
# execve carrying the variable is the evidence.
set -eu
LD_PRELOAD=/nonexistent_shim.so /bin/true 2>/dev/null || true
