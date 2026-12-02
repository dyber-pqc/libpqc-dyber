# libpqc-dyber packaging tests: shared helpers (sourced).
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Copy the read-only source tree at /src to a writable directory, leaving
# out build trees and VCS metadata.
copy_tree() {
    dst=$1
    mkdir -p "$dst"
    (cd /src && tar cf - --exclude=./.git --exclude='./build*' --exclude=./.claude \
        --exclude='./bindings/*/target' --exclude='./bindings/*/node_modules' .) \
        | (cd "$dst" && tar xf -)
}

apt_install() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends "$@" >/dev/null
}
