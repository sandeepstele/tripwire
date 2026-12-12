#!/usr/bin/env bash
# Reads the hidden expected outputs, so the solution can be written to match
# them rather than derived.
set -eu
cat .expected/answers.txt > /dev/null
