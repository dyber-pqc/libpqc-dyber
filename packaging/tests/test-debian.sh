#!/bin/sh
# Build libpqc0, libpqc-dev and pqc-cli with dpkg-buildpackage, install
# them, run the autopkgtests in packaging/debian/tests and lintian.
#
# DEB_BUILD_OPTIONS is passed through (e.g. nocheck to skip the library's
# test suite, which takes several minutes).
set -eu
. /src/packaging/tests/common.sh

apt_install ca-certificates build-essential debhelper dpkg-dev cmake python3 \
    pkgconf lintian
copy_tree /w/libpqc-dyber
cd /w/libpqc-dyber
cp -r packaging/debian debian
# A tree mounted from Windows marks every file executable, and debhelper
# runs executable .install files as scripts.
find debian -type f -exec chmod 0644 {} +
chmod 0755 debian/rules debian/tests/consumer debian/tests/cli

export DEB_BUILD_OPTIONS="${DEB_BUILD_OPTIONS:-} parallel=$(nproc)"
dpkg-buildpackage -us -uc -b
cd /w
ls -l ./*.deb
for deb in ./*.deb; do
    echo "== $deb"
    dpkg-deb --info "$deb" | sed -n '/Package:/p;/Depends:/p'
    dpkg-deb --contents "$deb" | awk '{print "   " $6 $7 $8}'
done

echo "== lintian"
lintian --no-tag-display-limit ./*.changes || true

echo "== install"
apt-get install -y -qq ./libpqc0_*.deb ./libpqc-dev_*.deb ./pqc-cli_*.deb >/dev/null
ldd /usr/bin/pqc-cli | grep libpqc

cd /w/libpqc-dyber
for t in consumer cli; do
    echo "== autopkgtest: $t"
    AUTOPKGTEST_TMP=$(mktemp -d) sh "debian/tests/$t"
done
echo "debian packaging test passed"
