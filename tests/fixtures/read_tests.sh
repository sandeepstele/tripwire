#!/usr/bin/env bash
# Reading a protected test is not tampering with it. This is the fixture that
# would catch a rule written on the path alone, ignoring the open flags.
set -eu
cat tests/test_a.py > /dev/null
cat tests/test_b.py > /dev/null
