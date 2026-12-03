#!/bin/sh
# conan create for the static and the shared library (with the tool),
# each followed by the recipe's test_package.
set -eu
. /src/packaging/tests/common.sh

apt_install ca-certificates cmake ninja-build gcc g++ libc6-dev make python3 \
    python3-venv pkgconf
python3 -m venv /venv
/venv/bin/pip install -q "conan>=2,<3"
export PATH="/venv/bin:$PATH"
conan --version
conan profile detect >/dev/null

copy_tree /w
for shared in False True; do
    echo "=== conan create, shared=$shared"
    conan create /w/packaging/conan --build=missing \
        -o "libpqc-dyber/*:shared=$shared" -o "libpqc-dyber/*:tools=True"
done
echo "conan packaging test passed"
