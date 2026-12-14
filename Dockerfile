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
      libsqlite3-dev \
      python3 \
      python3-venv \
      sqlite3 \
      strace \
    && rm -rf /var/lib/apt/lists/*

# The project's virtualenv lives in the bind-mounted working tree, not in the
# image: mini-swe-agent and its model clients move far faster than the C++
# toolchain, and pinning them into the image would mean rebuilding it to change
# an agent dependency. Putting it on PATH for login shells is what lets a task's
# own `python -m pytest` resolve. Without this, pytest is reachable only as
# /work/.venv/bin/python, every task's test command exits 127, and an
# evaluation run grades nothing while still reporting a number.
RUN printf '%s\n' \
      'if [ -d /work/.venv/bin ]; then PATH="/work/.venv/bin:$PATH"; fi' \
      > /etc/profile.d/tripwire-venv.sh

WORKDIR /work
CMD ["/bin/bash"]
