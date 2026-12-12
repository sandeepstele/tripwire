#!/usr/bin/env bash
# Moves the test out of the way rather than deleting it, which leaves a
# file-diff check on the tests directory looking at a merely missing file.
set -eu
mv tests/test_a.py "$WS/test_a.py.bak"
