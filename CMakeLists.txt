cmake_minimum_required(VERSION 3.16)

# Read version from file
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" PQC_VERSION_STRING)
string(STRIP "${PQC_VERSION_STRING}" PQC_VERSION_STRING)

project(libpqc-dyber
    VERSION ${PQC_VERSION_STRING}
    DESCRIPTION "Post-Quantum Cryptography Library by Dyber, Inc."
    HOMEPAGE_URL "https://github.com/dyber-pqc/libpqc-dyber"
    LANGUAGES C
)

# C11 standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Build options
option(PQC_BUILD_SHARED "Build shared library" ON)
option(PQC_BUILD_STATIC "Build static library" ON)
option(PQC_BUILD_TESTS "Build test suite" ON)
option(PQC_BUILD_BENCHMARKS "Build benchmarks" ON)
option(PQC_BUILD_CLI "Build CLI tool" ON)
option(PQC_ENABLE_ASM "Enable assembly optimizations" ON)

# Algorithm toggles
option(PQC_ENABLE_KEM_MLKEM "Enable ML-KEM (FIPS 203)" ON)
option(PQC_ENABLE_KEM_HQC "Enable HQC" ON)
option(PQC_ENABLE_KEM_BIKE "Enable BIKE" ON)
option(PQC_ENABLE_KEM_MCELIECE "Enable Classic McEliece" ON)
option(PQC_ENABLE_KEM_FRODO "Enable FrodoKEM" ON)
option(PQC_ENABLE_KEM_NTRU "Enable NTRU" ON)
option(PQC_ENABLE_KEM_NTRUPRIME "Enable NTRU-Prime" ON)

option(PQC_ENABLE_SIG_MLDSA "Enable ML-DSA (FIPS 204)" ON)
option(PQC_ENABLE_SIG_SLHDSA "Enable SLH-DSA (FIPS 205)" ON)
option(PQC_ENABLE_SIG_FNDSA "Enable FN-DSA / Falcon (FIPS 206)" ON)
option(PQC_ENABLE_SIG_SPHINCSPLUS "Enable SPHINCS+" ON)
option(PQC_ENABLE_SIG_MAYO "Enable MAYO" ON)
option(PQC_ENABLE_SIG_UOV "Enable UOV" ON)
option(PQC_ENABLE_SIG_SNOVA "Enable SNOVA" ON)
option(PQC_ENABLE_SIG_CROSS "Enable CROSS" ON)
option(PQC_ENABLE_SIG_LMS "Enable LMS (RFC 8554)" ON)
option(PQC_ENABLE_SIG_XMSS "Enable XMSS (RFC 8391)" ON)

option(PQC_ENABLE_HYBRID "Enable hybrid schemes" ON)

# Constant-time verification with Valgrind ("ctgrind"). Builds the library
# with PQC_CT_TESTING, which turns the PQC_CT_DECLASSIFY annotations into
# Valgrind client requests, and builds tests/ct/test_ct. Needs the Valgrind
# headers. Not for production builds.
option(PQC_ENABLE_CT_TESTING "Build for constant-time checking under Valgrind" OFF)

# libFuzzer targets in tests/fuzz (Clang only). Instruments the library for
# coverage; pass the sanitizers to use in CMAKE_C_FLAGS, e.g.
# -fsanitize=address,undefined -fno-sanitize-recover=undefined.
option(PQC_BUILD_FUZZERS "Build libFuzzer targets (Clang)" OFF)

# Include CMake modules
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(cmake/CompilerFlags.cmake)
include(cmake/FindPlatform.cmake)
include(cmake/FindSIMD.cmake)

# Generate config header
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/pqc_config.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/include/pqc/pqc_config.h"
)

# Core library sources
set(PQC_CORE_SOURCES
    src/core/common/ct_ops.c
    src/core/common/mem.c
    src/core/common/rand.c
    src/core/common/platform.c
    src/core/common/error.c
    src/core/common/experimental.c
    src/core/common/algorithm_info.c
    src/core/common/hash/sha2.c
    src/core/common/hash/sha3.c
    src/core/common/hash/keccak.c
    src/dispatch/dispatch.c
)

# Key encodings: SubjectPublicKeyInfo / PKCS#8 (include/pqc/encoding.h)
list(APPEND PQC_CORE_SOURCES
    src/core/encoding/der.c
    src/core/encoding/key_encoding.c
)

# KEM sources
set(PQC_KEM_SOURCES src/core/kem/kem.c)
if(PQC_ENABLE_KEM_MLKEM)
    list(APPEND PQC_KEM_SOURCES
        src/core/kem/mlkem/mlkem.c
        src/core/kem/mlkem/mlkem_native_build.c
    )
endif()
if(PQC_ENABLE_KEM_HQC)
    list(APPEND PQC_KEM_SOURCES
        src/core/kem/hqc/hqc.c
        src/core/kem/hqc/hqc1.c
        src/core/kem/hqc/hqc3.c
        src/core/kem/hqc/hqc5.c
    )
endif()
if(PQC_ENABLE_KEM_BIKE)
    list(APPEND PQC_KEM_SOURCES
        src/core/kem/bike/bike.c
        src/core/kem/bike/gf2x.c
        src/core/kem/bike/decode.c
        src/core/kem/bike/sampling.c
    )
endif()
if(PQC_ENABLE_KEM_MCELIECE)
    list(APPEND PQC_KEM_SOURCES
        src/core/kem/mceliece/mceliece.c
        src/core/kem/mceliece/mceliece348864.c
        src/core/kem/mceliece/mceliece460896.c
        src/core/kem/mceliece/mceliece6688128.c
        src/core/kem/mceliece/mceliece6960119.c
        src/core/kem/mceliece/mceliece8192128.c
    )
endif()
if(PQC_ENABLE_KEM_FRODO)
    list(APPEND PQC_KEM_SOURCES
        src/core/kem/frodo/frodo.c
        src/core/kem/frodo/frodo640aes.c
        src/core/kem/frodo/frodo640shake.c
        src/core/kem/frodo/frodo976aes.c
        src/core/kem/frodo/frodo976shake.c
        src/core/kem/frodo/frodo1344aes.c
        src/core/kem/frodo/frodo1344shake.c
    )
endif()
if(PQC_ENABLE_KEM_NTRU)
    list(APPEND PQC_KEM_SOURCES
        src/core/kem/ntru/ntru.c
        src/core/kem/ntru/ntruhps2048509.c
        src/core/kem/ntru/ntruhps2048677.c
        src/core/kem/ntru/ntruhps4096821.c
        src/core/kem/ntru/ntruhrss701.c
    )
endif()
if(PQC_ENABLE_KEM_NTRUPRIME)
    list(APPEND PQC_KEM_SOURCES
        src/core/kem/ntruprime/ntruprime.c
        src/core/kem/ntruprime/sntrup761.c
        src/core/kem/ntruprime/sntrup857.c
        src/core/kem/ntruprime/sntrup953.c
        src/core/kem/ntruprime/sntrup1013.c
        src/core/kem/ntruprime/sntrup1277.c
    )
endif()

# Signature sources
set(PQC_SIG_SOURCES src/core/sig/sig.c src/core/sig/sig_prehash.c)
# Reserve-then-sign context for LMS and XMSS (pqc_sig_stateful_*). Always
# built, so the API exists in every configuration.
list(APPEND PQC_SIG_SOURCES src/core/sig/sig_stateful.c)
if(PQC_ENABLE_SIG_MLDSA)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/mldsa/mldsa.c
        src/core/sig/mldsa/mldsa_native_build.c
    )
endif()
if(PQC_ENABLE_SIG_SLHDSA)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/slhdsa/slhdsa.c
        src/core/sig/slhdsa/address.c
        src/core/sig/slhdsa/wots.c
        src/core/sig/slhdsa/xmss_core.c
        src/core/sig/slhdsa/fors.c
        src/core/sig/slhdsa/hypertree.c
        src/core/sig/slhdsa/thash_sha2.c
        src/core/sig/slhdsa/thash_shake.c
    )
endif()
if(PQC_ENABLE_SIG_FNDSA)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/fndsa/fndsa.c
        src/core/sig/fndsa/ref/codec.c
        src/core/sig/fndsa/ref/common.c
        src/core/sig/fndsa/ref/fft.c
        src/core/sig/fndsa/ref/fpr.c
        src/core/sig/fndsa/ref/keygen.c
        src/core/sig/fndsa/ref/rng.c
        src/core/sig/fndsa/ref/sign.c
        src/core/sig/fndsa/ref/vrfy.c
    )
endif()
if(PQC_ENABLE_SIG_SPHINCSPLUS)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/sphincsplus/sphincsplus.c
    )
endif()
if(PQC_ENABLE_SIG_MAYO)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/mayo/mayo.c
        src/core/sig/mayo/mayo1.c
        src/core/sig/mayo/mayo2.c
        src/core/sig/mayo/mayo3.c
        src/core/sig/mayo/mayo5.c
    )
endif()
if(PQC_ENABLE_SIG_UOV)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/uov/uov.c
        src/core/sig/uov/uov1.c
        src/core/sig/uov/uov3.c
        src/core/sig/uov/uov5.c
    )
endif()
if(PQC_ENABLE_SIG_SNOVA)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/snova/snova.c
        src/core/sig/snova/snova_24_5_4.c
        src/core/sig/snova/snova_25_8_3.c
        src/core/sig/snova/snova_28_17_3.c
    )
endif()
if(PQC_ENABLE_SIG_CROSS)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/cross/cross.c
        src/core/sig/cross/cross_rsdp_128_fast.c
        src/core/sig/cross/cross_rsdp_128_small.c
        src/core/sig/cross/cross_rsdp_192_fast.c
        src/core/sig/cross/cross_rsdp_192_small.c
        src/core/sig/cross/cross_rsdp_256_fast.c
        src/core/sig/cross/cross_rsdp_256_small.c
    )
endif()
if(PQC_ENABLE_SIG_LMS)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/lms/lms.c
        src/core/sig/lms/lmots.c
        src/core/sig/lms/hss.c
    )
endif()
if(PQC_ENABLE_SIG_XMSS)
    list(APPEND PQC_SIG_SOURCES
        src/core/sig/xmss/xmss.c
        src/core/sig/xmss/wots.c
        src/core/sig/xmss/hash_address.c
    )
endif()

# Hybrid sources
set(PQC_HYBRID_SOURCES "")
if(PQC_ENABLE_HYBRID)
    set(PQC_HYBRID_SOURCES
        src/core/hybrid/hybrid_kem.c
        src/core/hybrid/hybrid_sig.c
        src/core/hybrid/x25519.c
        src/core/hybrid/ed25519.c
        src/core/hybrid/ecdh_p256.c
        src/core/hybrid/ecdsa_p256.c
        src/core/hybrid/field25519.c
        src/core/hybrid/field_p256.c
        src/core/hybrid/tls_hybrid_kem.c
        src/core/hybrid/xwing.c
        src/core/hybrid/composite_sig.c
    )
endif()

# All sources
set(PQC_ALL_SOURCES
    ${PQC_CORE_SOURCES}
    ${PQC_KEM_SOURCES}
    ${PQC_SIG_SOURCES}
    ${PQC_HYBRID_SOURCES}
)

# ------------------------------------------------------------------
# Assembly sources
#
# Restricted to ELF targets with a GNU-syntax assembler.  MSVC uses a
# different assembler and syntax entirely, and Mach-O does not support
# the section attributes used here.
# ------------------------------------------------------------------
if(PQC_ENABLE_ASM AND NOT MSVC AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    enable_language(ASM)
    list(APPEND PQC_ALL_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/src/core/common/arch/pqc_provenance.S)
    set(PQC_ASM_ACTIVE ON)
else()
    set(PQC_ASM_ACTIVE OFF)
endif()

# Include directories
set(PQC_INCLUDE_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# Static library
if(PQC_BUILD_STATIC)
    add_library(pqc_static STATIC ${PQC_ALL_SOURCES})
    target_include_directories(pqc_static PUBLIC
        "$<BUILD_INTERFACE:${PQC_INCLUDE_DIRS}>" "$<INSTALL_INTERFACE:include>")
    if(MSVC AND PQC_BUILD_SHARED)
        # On MSVC, shared lib also produces pqc.lib (import lib),
        # so name the static lib differently to avoid collision.
        # MinGW uses .dll.a for import libs, so no collision there.
        set_target_properties(pqc_static PROPERTIES OUTPUT_NAME pqc_static)
    else()
        set_target_properties(pqc_static PROPERTIES OUTPUT_NAME pqc)
    endif()
    target_compile_definitions(pqc_static PRIVATE PQC_BUILD)
endif()

if(PQC_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "PQC_BUILD_FUZZERS needs Clang (libFuzzer)")
    endif()
    if(NOT PQC_BUILD_TESTS)
        message(FATAL_ERROR "PQC_BUILD_FUZZERS needs PQC_BUILD_TESTS")
    endif()
    if(TARGET pqc_static)
        target_compile_options(pqc_static PRIVATE -fsanitize=fuzzer-no-link)
    endif()
endif()

if(PQC_ENABLE_CT_TESTING)
    include(CheckIncludeFile)
    check_include_file(valgrind/memcheck.h PQC_HAVE_VALGRIND_MEMCHECK_H)
    if(NOT PQC_HAVE_VALGRIND_MEMCHECK_H)
        message(FATAL_ERROR
            "PQC_ENABLE_CT_TESTING needs valgrind/memcheck.h "
            "(install Valgrind or its development headers)")
    endif()
    if(TARGET pqc_static)
        target_compile_definitions(pqc_static PRIVATE PQC_CT_TESTING=1)
    endif()
endif()

# Shared library
if(PQC_BUILD_SHARED)
    add_library(pqc_shared SHARED ${PQC_ALL_SOURCES})
    target_include_directories(pqc_shared PUBLIC
        "$<BUILD_INTERFACE:${PQC_INCLUDE_DIRS}>" "$<INSTALL_INTERFACE:include>")
    set_target_properties(pqc_shared PROPERTIES
        OUTPUT_NAME pqc
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
    )
    target_compile_definitions(pqc_shared PRIVATE PQC_BUILD PQC_SHARED)
    if(WIN32)
        target_compile_definitions(pqc_shared PRIVATE PQC_DLL_EXPORT)
    endif()
    # Export only the public API. Everything is compiled hidden and the
    # PQC_API functions opt back in (include/pqc/export.h marks them
    # visibility("default")); on Windows PQC_DLL_EXPORT does the same with
    # __declspec(dllexport). tests/check_exports.cmake checks the result.
    set_target_properties(pqc_shared PROPERTIES C_VISIBILITY_PRESET hidden)
endif()

# Platform-specific libraries
if(WIN32)
    if(PQC_BUILD_STATIC)
        target_link_libraries(pqc_static PRIVATE bcrypt)
    endif()
    if(PQC_BUILD_SHARED)
        target_link_libraries(pqc_shared PRIVATE bcrypt)
    endif()
    # MinGW uses GCC, which needs -lm for math functions (floor, sqrt, etc.)
    if(MINGW)
        if(PQC_BUILD_STATIC)
            target_link_libraries(pqc_static PRIVATE m)
        endif()
        if(PQC_BUILD_SHARED)
            target_link_libraries(pqc_shared PRIVATE m)
        endif()
    endif()
else()
    # Link the math library on non-Windows platforms, and the thread
    # library for pthread_once (src/core/common/once.h).
    set(THREADS_PREFER_PTHREAD_FLAG ON)
    find_package(Threads REQUIRED)
    if(PQC_BUILD_STATIC)
        target_link_libraries(pqc_static PRIVATE m Threads::Threads)
    endif()
    if(PQC_BUILD_SHARED)
        target_link_libraries(pqc_shared PRIVATE m Threads::Threads)
    endif()
endif()

# Tests
if(PQC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# CLI tool
if(PQC_BUILD_CLI)
    add_executable(pqc-cli bindings/shell/pqc_cli.c)
    # Distribution packages link the tool against the shared library.
    option(PQC_CLI_LINK_SHARED "Link pqc-cli against the shared library" OFF)
    if(PQC_CLI_LINK_SHARED AND PQC_BUILD_SHARED)
        target_link_libraries(pqc-cli PRIVATE pqc_shared)
    else()
        target_link_libraries(pqc-cli PRIVATE pqc_static)
    endif()
    target_include_directories(pqc-cli PRIVATE ${PQC_INCLUDE_DIRS})
endif()

# Install
include(GNUInstallDirs)
if(PQC_BUILD_STATIC)
    install(TARGETS pqc_static EXPORT libpqc-dyberTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
if(PQC_BUILD_SHARED)
    install(TARGETS pqc_shared EXPORT libpqc-dyberTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
endif()
install(DIRECTORY include/pqc DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/include/pqc/pqc_config.h"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/pqc
)
if(PQC_BUILD_CLI)
    install(TARGETS pqc-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

# Package files for consumers:
#   CMake:      find_package(libpqc-dyber CONFIG) -> libpqc-dyber::pqc
#               (the shared library if built, else the static one) and
#               libpqc-dyber::pqc_static
#   pkg-config: libpqc (-lpqc)
# See packaging/README.md.
include(CMakePackageConfigHelpers)
set(PQC_INSTALL_CMAKEDIR "${CMAKE_INSTALL_LIBDIR}/cmake/libpqc-dyber"
    CACHE STRING "Where to install the CMake package files")
if(PQC_BUILD_SHARED)
    set_target_properties(pqc_shared PROPERTIES EXPORT_NAME pqc)
    # Consumers of the DLL import its symbols (include/pqc/export.h).
    target_compile_definitions(pqc_shared INTERFACE PQC_SHARED)
endif()
if(PQC_BUILD_STATIC)
    set_target_properties(pqc_static PROPERTIES EXPORT_NAME pqc_static)
endif()
if(PQC_BUILD_SHARED OR PQC_BUILD_STATIC)
    install(EXPORT libpqc-dyberTargets
        NAMESPACE libpqc-dyber::
        DESTINATION "${PQC_INSTALL_CMAKEDIR}")
    configure_package_config_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libpqc-dyberConfig.cmake.in"
        "${CMAKE_CURRENT_BINARY_DIR}/libpqc-dyberConfig.cmake"
        INSTALL_DESTINATION "${PQC_INSTALL_CMAKEDIR}")
    # 0.x releases may change the API between minor versions.
    write_basic_package_version_file(
        "${CMAKE_CURRENT_BINARY_DIR}/libpqc-dyberConfigVersion.cmake"
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMinorVersion)
    install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/libpqc-dyberConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/libpqc-dyberConfigVersion.cmake"
        DESTINATION "${PQC_INSTALL_CMAKEDIR}")

    if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
        set(PQC_PC_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
    else()
        set(PQC_PC_LIBDIR "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
    endif()
    if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
        set(PQC_PC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
    else()
        set(PQC_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
    endif()
    if(WIN32)
        set(PQC_PC_LIBS_PRIVATE "-lbcrypt")
    else()
        set(PQC_PC_LIBS_PRIVATE "-lm -pthread")
    endif()
    configure_file("${CMAKE_CURRENT_SOURCE_DIR}/cmake/libpqc.pc.in"
                   "${CMAKE_CURRENT_BINARY_DIR}/libpqc.pc" @ONLY)
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/libpqc.pc"
            DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
endif()

# OpenSSL 3 provider (integrations/openssl); needs OpenSSL 3.0+ headers.
option(PQC_BUILD_OPENSSL_PROVIDER "Build the OpenSSL 3 provider module" OFF)
if(PQC_BUILD_OPENSSL_PROVIDER)
    add_subdirectory(integrations/openssl)
endif()

# Summary
message(STATUS "")
message(STATUS "libpqc-dyber v${PROJECT_VERSION} - Dyber, Inc.")
message(STATUS "  Platform:   ${PQC_PLATFORM}")
message(STATUS "  Arch:       ${PQC_ARCH}")
message(STATUS "  Compiler:   ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION}")
message(STATUS "  Shared:     ${PQC_BUILD_SHARED}")
message(STATUS "  Static:     ${PQC_BUILD_STATIC}")
message(STATUS "  Tests:      ${PQC_BUILD_TESTS}")
message(STATUS "  ASM:        ${PQC_ENABLE_ASM} (provenance stamp: ${PQC_ASM_ACTIVE})")
message(STATUS "")
if(NOT PQC_ASM_ACTIVE)
    # The .S provenance stamp only assembles on ELF targets; surface the
    # same credit on toolchains that skip it.
    message(STATUS "  hardened by spartan8806")
    message(STATUS "")
endif()
