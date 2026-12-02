# libpqc-dyber OpenSSL 3.x Provider
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Two ways to build:
#
#   In the libpqc-dyber tree:  cmake -S . -B build -DPQC_BUILD_OPENSSL_PROVIDER=ON
#   Standalone, against an installed libpqc-dyber:
#       cmake -S integrations/openssl -B build-prov -DCMAKE_PREFIX_PATH=/path/to/prefix
#
# The module is pqc_provider.so (.dylib on macOS, .dll on Windows), without
# a "lib" prefix, so OpenSSL loads it by the name "pqc_provider".

cmake_minimum_required(VERSION 3.16)
project(pqc_provider LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

include(GNUInstallDirs)

# --------------------------------------------------------------------------
# Dependencies
# --------------------------------------------------------------------------

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
message(STATUS "pqc_provider: OpenSSL ${OPENSSL_VERSION} (${OPENSSL_INCLUDE_DIR})")

if(TARGET pqc_shared)
    # In-tree build: use the library target directly.
    set(PQC_PROVIDER_LIBPQC pqc_shared)
    set(PQC_PROVIDER_IN_TREE ON)
elseif(TARGET pqc_static)
    # In-tree, static only: the module needs position-independent code.
    set_target_properties(pqc_static PROPERTIES POSITION_INDEPENDENT_CODE ON)
    set(PQC_PROVIDER_LIBPQC pqc_static)
    set(PQC_PROVIDER_IN_TREE ON)
else()
    # Standalone: the installed CMake package (lib/cmake/libpqc-dyber).
    if(DEFINED LIBPQC_DIR)
        list(APPEND CMAKE_PREFIX_PATH "${LIBPQC_DIR}")
    elseif(DEFINED ENV{LIBPQC_DIR})
        list(APPEND CMAKE_PREFIX_PATH "$ENV{LIBPQC_DIR}")
    endif()
    find_package(libpqc-dyber CONFIG REQUIRED)
    set(PQC_PROVIDER_LIBPQC libpqc-dyber::pqc)
    set(PQC_PROVIDER_IN_TREE OFF)
endif()

# --------------------------------------------------------------------------
# Provider module
# --------------------------------------------------------------------------

add_library(pqc_provider MODULE
    src/pqc_provider.c
    src/pqc_keymgmt_prov.c
    src/pqc_kem_prov.c
    src/pqc_sig_prov.c
    src/pqc_codec_prov.c
)
target_include_directories(pqc_provider PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(pqc_provider PRIVATE ${PQC_PROVIDER_LIBPQC} OpenSSL::Crypto)

set_target_properties(pqc_provider PROPERTIES
    PREFIX ""
    OUTPUT_NAME "pqc_provider"
    C_VISIBILITY_PRESET hidden
)
if(APPLE)
    # OpenSSL's DSO loader looks for "<name>.dylib" on macOS.
    set_target_properties(pqc_provider PROPERTIES SUFFIX ".dylib")
endif()
if(PQC_PROVIDER_IN_TREE)
    # Keep the module next to the other build outputs' rpath.
    set_target_properties(pqc_provider PROPERTIES
        LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(pqc_provider PRIVATE -Wall -Wextra)
elseif(MSVC)
    target_compile_options(pqc_provider PRIVATE /W4)
endif()

# --------------------------------------------------------------------------
# Install: <libdir>/ossl-modules by default, which is OpenSSL's MODULESDIR
# when the install prefix is OpenSSL's (e.g. /usr on Debian with the
# multiarch libdir). Override with -DPQC_OPENSSL_MODULES_DIR=...
# --------------------------------------------------------------------------

find_program(PQC_OPENSSL_PROGRAM openssl
    HINTS "${OPENSSL_ROOT_DIR}/bin" "${OPENSSL_INCLUDE_DIR}/../bin")
if(PQC_OPENSSL_PROGRAM)
    execute_process(COMMAND "${PQC_OPENSSL_PROGRAM}" version -m
        OUTPUT_VARIABLE _pqc_ossl_m OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(_pqc_ossl_m MATCHES "MODULESDIR: \"([^\"]+)\"")
        message(STATUS "pqc_provider: this OpenSSL loads modules from ${CMAKE_MATCH_1}")
    endif()
endif()

set(PQC_OPENSSL_MODULES_DIR "${CMAKE_INSTALL_LIBDIR}/ossl-modules"
    CACHE PATH "Where to install the provider module (relative to the prefix, or absolute)")

install(TARGETS pqc_provider
    LIBRARY DESTINATION "${PQC_OPENSSL_MODULES_DIR}"
    RUNTIME DESTINATION "${PQC_OPENSSL_MODULES_DIR}")

# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------

option(PQC_PROVIDER_BUILD_TESTS "Build the OpenSSL provider tests" ON)

if(PQC_PROVIDER_BUILD_TESTS)
    enable_testing()

    # The test only talks to OpenSSL: everything goes through the provider.
    add_executable(test_openssl_provider tests/test_openssl_provider.c)
    target_link_libraries(test_openssl_provider PRIVATE OpenSSL::Crypto)

    # NIST ACVP vectors, when building from the source tree.
    set(_pqc_kat_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/kat")
    set(_pqc_kat_args "")
    if(EXISTS "${_pqc_kat_dir}/mlkem_acvp.txt")
        set(_pqc_kat_args
            --kat "${_pqc_kat_dir}/mlkem_acvp.txt"
            --kat "${_pqc_kat_dir}/mldsa_acvp.txt"
            --kat "${_pqc_kat_dir}/slhdsa_acvp.txt")
    endif()

    add_test(NAME openssl_provider_test
             COMMAND test_openssl_provider ${_pqc_kat_args})
    set_tests_properties(openssl_provider_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=$<TARGET_FILE_DIR:pqc_provider>"
        LABELS "openssl-provider"
        TIMEOUT 900)

    find_program(PQC_PROVIDER_BASH bash)
    if(PQC_PROVIDER_BASH AND PQC_OPENSSL_PROGRAM AND NOT WIN32)
        add_test(NAME openssl_provider_cli
                 COMMAND "${PQC_PROVIDER_BASH}"
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_test.sh"
                         "$<TARGET_FILE_DIR:pqc_provider>"
                         "${PQC_OPENSSL_PROGRAM}")
        set_tests_properties(openssl_provider_cli PROPERTIES
            LABELS "openssl-provider"
            TIMEOUT 900)
    endif()
endif()
