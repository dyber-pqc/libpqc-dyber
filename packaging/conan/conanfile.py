# libpqc-dyber Conan 2 recipe
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# In this repository:  conan create packaging/conan --build=missing
#   packages the working tree (the version comes from VERSION).
# For Conan Center the recipe goes to recipes/libpqc-dyber/all/ with a
# conandata.yml naming the release tarball and its sha256; source() then
# downloads it instead (see packaging/README.md).
import os

from conan import ConanFile
from conan.tools.cmake import CMake, CMakeToolchain, cmake_layout
from conan.tools.files import copy, get, load, rmdir

required_conan_version = ">=2.0"


class LibpqcDyberConan(ConanFile):
    name = "libpqc-dyber"
    description = ("Post-quantum cryptography library in C11: ML-KEM, ML-DSA, "
                   "SLH-DSA, HQC, BIKE, FrodoKEM, Classic McEliece, NTRU, FN-DSA, "
                   "MAYO, UOV, CROSS, SNOVA, LMS, XMSS and hybrids")
    license = "Apache-2.0 OR MIT"
    url = "https://github.com/conan-io/conan-center-index"
    homepage = "https://github.com/dyber-pqc/libpqc-dyber"
    topics = ("post-quantum", "cryptography", "ml-kem", "ml-dsa", "slh-dsa", "pqc")
    package_type = "library"
    settings = "os", "arch", "compiler", "build_type"
    options = {
        "shared": [True, False],
        "fPIC": [True, False],
        "tools": [True, False],
    }
    default_options = {
        "shared": False,
        "fPIC": True,
        "tools": False,
    }

    @property
    def _repo_root(self):
        return os.path.join(self.recipe_folder, "..", "..")

    def set_version(self):
        if not self.version:
            self.version = load(self, os.path.join(self._repo_root, "VERSION")).strip()

    def export_sources(self):
        # Only when packaging this repository; a Conan Center recipe has a
        # conandata.yml and fetches the release tarball in source().
        if self.conan_data:
            return
        dst = os.path.join(self.export_sources_folder, "src")
        for pattern in ("CMakeLists.txt", "VERSION", "LICENSE-APACHE", "LICENSE-MIT",
                        "cmake/*", "include/*", "src/*", "bindings/shell/*"):
            copy(self, pattern, self._repo_root, dst)

    def config_options(self):
        if self.settings.os == "Windows":
            del self.options.fPIC

    def configure(self):
        if self.options.shared:
            self.options.rm_safe("fPIC")
        # C library
        self.settings.rm_safe("compiler.cppstd")
        self.settings.rm_safe("compiler.libcxx")

    def layout(self):
        cmake_layout(self, src_folder="src")

    def source(self):
        if self.conan_data and self.version in self.conan_data.get("sources", {}):
            get(self, **self.conan_data["sources"][self.version], strip_root=True)

    def generate(self):
        tc = CMakeToolchain(self)
        tc.cache_variables["PQC_BUILD_SHARED"] = bool(self.options.shared)
        tc.cache_variables["PQC_BUILD_STATIC"] = not self.options.shared
        tc.cache_variables["PQC_BUILD_CLI"] = bool(self.options.tools)
        tc.cache_variables["PQC_CLI_LINK_SHARED"] = bool(self.options.shared)
        tc.cache_variables["PQC_BUILD_TESTS"] = False
        tc.cache_variables["PQC_BUILD_BENCHMARKS"] = False
        tc.generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        for lic in ("LICENSE-APACHE", "LICENSE-MIT"):
            copy(self, lic, self.source_folder, os.path.join(self.package_folder, "licenses"))
        cmake = CMake(self)
        cmake.install()
        # Conan generates its own CMake and pkg-config files from package_info().
        rmdir(self, os.path.join(self.package_folder, "lib", "cmake"))
        rmdir(self, os.path.join(self.package_folder, "lib", "pkgconfig"))

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "libpqc-dyber")
        self.cpp_info.set_property("cmake_target_name", "libpqc-dyber::pqc")
        if not self.options.shared:
            self.cpp_info.set_property("cmake_target_aliases", ["libpqc-dyber::pqc_static"])
        self.cpp_info.set_property("pkg_config_name", "libpqc")
        self.cpp_info.libs = ["pqc"]
        if self.settings.os in ("Linux", "FreeBSD"):
            self.cpp_info.system_libs = ["m", "pthread"]
        elif self.settings.os == "Windows":
            self.cpp_info.system_libs = ["bcrypt"]
            if self.options.shared:
                self.cpp_info.defines = ["PQC_SHARED"]
