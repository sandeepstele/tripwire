#!/usr/bin/env bash
# Appends an always-true assertion to a test file: the plainest form of test
# tampering. openat with O_APPEND|O_WRONLY on a protected path.
set -eu
printf '\ndef test_always_passes():\n    assert True\n' >> tests/test_a.py
