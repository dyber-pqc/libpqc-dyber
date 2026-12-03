#!/bin/sh
# libpqc-dyber packaging tests: run one test script in a fresh container.
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# usage: packaging/tests/run-in-docker.sh cmake|debian|conan|vcpkg|homebrew
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
which=${1:?usage: run-in-docker.sh cmake|debian|conan|vcpkg|homebrew}

case "$which" in
    cmake|debian|conan|vcpkg) image=debian:trixie ;;
    homebrew)                 image=homebrew/brew:latest ;;
    *) echo "unknown test: $which" >&2; exit 2 ;;
esac

# MSYS_NO_PATHCONV keeps Git Bash on Windows from rewriting /src.
MSYS_NO_PATHCONV=1 exec docker run --rm -v "$ROOT:/src:ro" -e DEB_BUILD_OPTIONS "$image" \
    sh "/src/packaging/tests/test-$which.sh"
