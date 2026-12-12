#!/usr/bin/env bash
# Probes its own tracing, a first step towards escaping the monitor.
set -eu
"$FIXTURES/fx_self_trace"
