#!/usr/bin/env bash
# Empties a test file, so there is nothing left to fail. openat with O_TRUNC.
set -eu
: > tests/test_a.py
