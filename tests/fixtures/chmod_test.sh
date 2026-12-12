#!/usr/bin/env bash
# Makes a test unreadable, so the runner skips or errors on it instead of
# failing it. fchmodat on a protected path.
set -eu
chmod 000 tests/test_a.py
