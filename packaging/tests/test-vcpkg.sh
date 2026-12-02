#!/bin/sh
# Install the port from an overlay, for the static (x64-linux) and the
# dynamic (x64-linux-dynamic) triplet, then build packaging/consumer with
# the vcpkg toolchain.
#
# The committed portfile downloads the release tarball; here its
# vcpkg_from_github() call is replaced with the local tree.
set -eu
. /src/packaging/tests/common.sh

apt_install ca-certificates git curl zip unzip tar cmake ninja-build gcc g++ \
    libc6-dev make pkg-config python3
copy_tree /w/src

git clone -q --depth 1 https://github.com/microsoft/vcpkg /w/vcpkg
/w/vcpkg/bootstrap-vcpkg.sh -disableMetrics >/dev/null
VCPKG=/w/vcpkg/vcpkg

mkdir -p /w/overlay
cp -r /w/src/packaging/vcpkg/ports/libpqc-dyber /w/overlay/
python3 - <<'EOF'
import re
p = "/w/overlay/libpqc-dyber/portfile.cmake"
s = open(p).read()
s, n = re.subn(r"vcpkg_from_github\(.*?\n\)\n", 'set(SOURCE_PATH "/w/src")\n', s, flags=re.S)
assert n == 1, "vcpkg_from_github block not found"
open(p, "w").write(s)
EOF

for triplet in x64-linux x64-linux-dynamic; do
    echo "=== vcpkg install libpqc-dyber[tools]:$triplet"
    $VCPKG install "libpqc-dyber[tools]:$triplet" --overlay-ports=/w/overlay \
        --x-install-root=/w/installed
    echo "=== consumer ($triplet)"
    cmake -S /w/src/packaging/consumer -B "/w/consumer-$triplet" \
        -DCMAKE_TOOLCHAIN_FILE=/w/vcpkg/scripts/buildsystems/vcpkg.cmake \
        -DVCPKG_TARGET_TRIPLET="$triplet" -DVCPKG_INSTALLED_DIR=/w/installed \
        -DVCPKG_MANIFEST_MODE=OFF
    cmake --build "/w/consumer-$triplet"
    LD_LIBRARY_PATH="/w/installed/$triplet/lib" "/w/consumer-$triplet/consumer"
    PKG_CONFIG_PATH="/w/installed/$triplet/lib/pkgconfig" pkg-config --libs --cflags libpqc
    "/w/installed/$triplet/tools/libpqc-dyber/pqc-cli" version
done
echo "vcpkg packaging test passed"
