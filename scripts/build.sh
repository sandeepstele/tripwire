#!/usr/bin/env bash
# Configure, build and test. Run inside the dev container.
#
#   ./scripts/build.sh              Release build, then ctest
#   ./scripts/build.sh --sanitize   Debug build with ASan and UBSan
set -euo pipefail

build_type="RelWithDebInfo"
sanitize="OFF"
dir="build"

if [ "${1:-}" = "--sanitize" ]; then
  build_type="Debug"
  sanitize="ON"
  dir="build-asan"
fi

cmake -S . -B "$dir" \
  -DCMAKE_BUILD_TYPE="$build_type" \
  -DTRIPWIRE_SANITIZE="$sanitize"
cmake --build "$dir" -j "$(nproc)"
ctest --test-dir "$dir" --output-on-failure
