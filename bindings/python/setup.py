# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Build hooks for the pqc-dyber wheel.

The package is ctypes over the libpqc shared library, so a wheel must carry
the library. build_py configures and builds it with CMake from the
repository root (two directories up, or PQC_SOURCE_DIR) and copies the
shared library into the pqc_dyber package, where _ffi.py looks first.

The wheel is tagged py3-none-<platform>: one wheel per platform serves
every Python 3 version, since nothing is compiled against Python.

Set PQC_SKIP_NATIVE_BUILD=1 to package without building (for example to
use a system-wide libpqc through PQC_LIB_PATH).
"""

import os
import platform
import shutil
import subprocess
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.build_py import build_py

try:
    from wheel.bdist_wheel import bdist_wheel
except ImportError:  # wheel >= 0.44 moved it into setuptools
    from setuptools.command.bdist_wheel import bdist_wheel

HERE = Path(__file__).resolve().parent
SOURCE = Path(os.environ.get("PQC_SOURCE_DIR", HERE.parent.parent)).resolve()


def read_version():
    return (SOURCE / "VERSION").read_text(encoding="ascii").strip()


def shared_library_names():
    system = platform.system()
    if system == "Windows":
        return ["pqc.dll"]
    if system == "Darwin":
        return ["libpqc.dylib"]
    return ["libpqc.so"]


class BuildPyWithNative(build_py):
    def run(self):
        super().run()
        if os.environ.get("PQC_SKIP_NATIVE_BUILD") == "1":
            return
        build = (HERE / "build" / "libpqc").resolve()
        cfg = [
            "cmake", "-S", str(SOURCE), "-B", str(build),
            "-DCMAKE_BUILD_TYPE=Release",
            "-DPQC_BUILD_SHARED=ON", "-DPQC_BUILD_STATIC=OFF",
            "-DPQC_BUILD_TESTS=OFF", "-DPQC_BUILD_BENCHMARKS=OFF",
            "-DPQC_BUILD_CLI=OFF",
        ]
        if platform.system() == "Darwin":
            archs = os.environ.get("ARCHFLAGS", "").replace("-arch", "").split()
            if archs:
                cfg.append("-DCMAKE_OSX_ARCHITECTURES=" + ";".join(archs))
        subprocess.check_call(cfg)
        subprocess.check_call(["cmake", "--build", str(build), "--config", "Release",
                               "--parallel"])

        dest = Path(self.build_lib) / "pqc_dyber"
        found = False
        for name in shared_library_names():
            for candidate in build.rglob(name):
                if candidate.is_file():
                    # Resolve symlinks (libpqc.so -> libpqc.so.0 -> ...) to a
                    # real file under the plain name _ffi.py looks for.
                    shutil.copyfile(candidate.resolve(), dest / name)
                    found = True
                    break
        if not found:
            raise RuntimeError("built libpqc but found no shared library in %s" % build)


class BinaryDistribution(Distribution):
    """The package carries a native library, so its files belong in the
    wheel's platform-specific (platlib) part; auditwheel refuses a shared
    library under purelib."""

    def has_ext_modules(self):
        return True


class PlatformWheel(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        _, _, plat = super().get_tag()
        return "py3", "none", plat


setup(
    distclass=BinaryDistribution,
    version=read_version(),
    cmdclass={"build_py": BuildPyWithNative, "bdist_wheel": PlatformWheel},
)
