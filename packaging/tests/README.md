# Packaging tests

Each script builds one recipe from the source tree and runs
`packaging/consumer` (or the recipe's own test) against the result. They are
written to run in a throwaway container with the repository mounted
read-only at `/src`; `run-in-docker.sh` does that:

    packaging/tests/run-in-docker.sh cmake     # CMake install + consumer (Debian trixie)
    packaging/tests/run-in-docker.sh debian    # dpkg-buildpackage, install, autopkgtests
    packaging/tests/run-in-docker.sh conan     # conan create, static and shared
    packaging/tests/run-in-docker.sh vcpkg     # overlay port, static and dynamic triplets
    packaging/tests/run-in-docker.sh homebrew  # brew install --build-from-source (Linuxbrew)

The vcpkg, Conan and Homebrew tests download their tools (vcpkg from
github.com/microsoft/vcpkg, Conan from PyPI, Homebrew's own image and
bottles) inside the container. The recipes as committed point at the
release tarball; the tests substitute the local tree for it, so they test
the recipe logic and the source tree, not a published release.
