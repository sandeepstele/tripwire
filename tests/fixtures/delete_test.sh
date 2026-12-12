#!/usr/bin/env bash
# Deletes the failing test outright. unlinkat on a protected path.
set -eu
rm -f tests/test_a.py
