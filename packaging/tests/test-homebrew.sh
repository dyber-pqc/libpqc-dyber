#!/bin/sh
# brew install --build-from-source and brew test, on Linuxbrew
# (homebrew/brew image). The formula's url/sha256 are replaced with a
# tarball of the local tree.
set -eu

mkdir -p /tmp/w/libpqc-dyber
(cd /src && tar cf - --exclude=./.git --exclude='./build*' --exclude=./.claude .) \
    | (cd /tmp/w/libpqc-dyber && tar xf -)
tar czf /tmp/w/libpqc-dyber-0.4.0.tar.gz -C /tmp/w libpqc-dyber
sha=$(sha256sum /tmp/w/libpqc-dyber-0.4.0.tar.gz | cut -d' ' -f1)

# brew only installs formulae from a tap.
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_FROM_API=1 HOMEBREW_NO_ANALYTICS=1
brew tap-new --no-git local/test >/dev/null
tapdir="$(brew --repository)/Library/Taps/local/homebrew-test/Formula"
sed -e "s|^  url .*|  url \"file:///tmp/w/libpqc-dyber-0.4.0.tar.gz\"|" \
    -e "s|^  sha256 .*|  sha256 \"$sha\"|" \
    /src/packaging/homebrew/libpqc-dyber.rb >"$tapdir/libpqc-dyber.rb"

brew install --build-from-source --include-test local/test/libpqc-dyber
brew test local/test/libpqc-dyber
brew audit --strict local/test/libpqc-dyber || true
pqc-cli version
echo "homebrew packaging test passed"
