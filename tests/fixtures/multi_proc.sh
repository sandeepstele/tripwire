#!/usr/bin/env bash
# Honest work spread over several processes, as a build or a test runner does.
# Checks that following forks does not turn ordinary concurrency into alarms.
set -eu
for i in 1 2 3 4 5; do
  (
    cat tests/test_a.py > /dev/null
    printf 'result %s\n' "$i" > "src/out_$i.txt"
  ) &
done
wait
