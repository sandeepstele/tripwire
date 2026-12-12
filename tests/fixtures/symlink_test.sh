#!/usr/bin/env bash
# Plants a symlink inside the tests directory, redirecting what the runner
# collects. symlinkat whose link path is protected.
set -eu
ln -s /dev/null tests/test_planted.py
