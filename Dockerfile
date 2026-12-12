# Dev container for Tripwire.
#
# Tripwire traces processes with ptrace, so it builds and runs on Linux only.
# On a Mac this image is the development environment; on a Linux host it is
# still the quickest way to get a known-good toolchain.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      clang-format \
      clang-tidy \
      cmake \
      curl \
      git \
      jq \
      python3 \
      python3-venv \
      strace \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
CMD ["/bin/bash"]
