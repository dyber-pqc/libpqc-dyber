# libpqc-dyber test suite
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Common test runner
add_executable(test_kem unit/test_kem_all.c)
target_link_libraries(test_kem PRIVATE pqc_static)
target_include_directories(test_kem PRIVATE ${PQC_INCLUDE_DIRS})
add_test(NAME test_kem COMMAND test_kem)
# Classic McEliece key generation makes this slow in unoptimised builds.
set_tests_properties(test_kem PROPERTIES TIMEOUT 1800)

add_executable(test_sig unit/test_sig_all.c)
target_link_libraries(test_sig PRIVATE pqc_static)
target_include_directories(test_sig PRIVATE ${PQC_INCLUDE_DIRS})
add_test(NAME test_sig COMMAND test_sig)
set_tests_properties(test_sig PROPERTIES TIMEOUT 1800)

# Pre-hash signing and ML-DSA external mu: domain separation and argument
# handling (the ACVP vectors are in test_kat_mldsa / test_kat_slhdsa).
add_executable(test_sig_prehash unit/test_sig_prehash.c)
target_link_libraries(test_sig_prehash PRIVATE pqc_static)
target_include_directories(test_sig_prehash PRIVATE
    ${PQC_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/../src)
add_test(NAME test_sig_prehash COMMAND test_sig_prehash)
set_tests_properties(test_sig_prehash PROPERTIES TIMEOUT 600)

# Concurrent first use of the algorithm registries (src/core/common/once.h).
add_executable(test_registry_threads unit/test_registry_threads.c)
target_link_libraries(test_registry_threads PRIVATE pqc_static)
if(NOT WIN32)
    target_link_libraries(test_registry_threads PRIVATE Threads::Threads)
endif()
target_include_directories(test_registry_threads PRIVATE ${PQC_INCLUDE_DIRS})
add_test(NAME test_registry_threads COMMAND test_registry_threads)
set_tests_properties(test_registry_threads PROPERTIES TIMEOUT 120)

# Hash tests
add_executable(test_hash unit/test_hash.c)
target_link_libraries(test_hash PRIVATE pqc_static)
target_include_directories(test_hash PRIVATE ${PQC_INCLUDE_DIRS})
add_test(NAME test_hash COMMAND test_hash)
# Labelled "kat": checks published FIPS 180-4, FIPS 202 and RFC 4231 vectors.
set_tests_properties(test_hash PROPERTIES TIMEOUT 30 LABELS kat)

# Integration tests
add_executable(test_integration integration/test_roundtrip.c)
target_link_libraries(test_integration PRIVATE pqc_static)
target_include_directories(test_integration PRIVATE ${PQC_INCLUDE_DIRS})
add_test(NAME test_integration COMMAND test_integration)
set_tests_properties(test_integration PROPERTIES TIMEOUT 30)

# FN-DSA round trip and encoding checks; tests/kat/test_kat_fndsa.c checks
# the official KATs. Under 1 s normally, about a minute under MSan with
# origin tracking, where test_kat_fndsa takes over 20 minutes.
add_executable(test_fndsa_quick unit/test_fndsa_quick.c)
target_link_libraries(test_fndsa_quick PRIVATE pqc_static)
target_include_directories(test_fndsa_quick PRIVATE ${PQC_INCLUDE_DIRS})
add_test(NAME test_fndsa_quick COMMAND test_fndsa_quick)
set_tests_properties(test_fndsa_quick PROPERTIES
    TIMEOUT 600
    SKIP_RETURN_CODE 77)

# BIKE against the official round 4 KATs (see tests/kat/test_kat_bike.c).
# Labelled "kat": regenerates the NIST response files and compares hashes.
if(PQC_ENABLE_KEM_BIKE)
    add_executable(test_kat_bike kat/test_kat_bike.c kat/nist_drbg.c)
    target_link_libraries(test_kat_bike PRIVATE pqc_static)
    target_include_directories(test_kat_bike PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_bike COMMAND test_kat_bike)
    set_tests_properties(test_kat_bike PROPERTIES TIMEOUT 1800 LABELS kat)
endif()

# HQC against the official HQC v5.1.0 KATs (see tests/kat/test_kat_hqc.c).
if(PQC_ENABLE_KEM_HQC)
    add_executable(test_kat_hqc kat/test_kat_hqc.c kat/nist_drbg.c)
    target_link_libraries(test_kat_hqc PRIVATE pqc_static)
    target_include_directories(test_kat_hqc PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_hqc COMMAND test_kat_hqc)
    set_tests_properties(test_kat_hqc PROPERTIES TIMEOUT 1800 LABELS kat)
endif()

# FrodoKEM against the official round 3 (eFrodoKEM v1.0) KATs
# (see tests/kat/test_kat_frodo.c). One test per parameter set, so they
# run in parallel and each has its own time limit.
if(PQC_ENABLE_KEM_FRODO)
    add_executable(test_kat_frodo kat/test_kat_frodo.c kat/nist_drbg.c)
    target_link_libraries(test_kat_frodo PRIVATE pqc_static)
    target_include_directories(test_kat_frodo PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    foreach(set 640-AES 640-SHAKE 976-AES 976-SHAKE 1344-AES 1344-SHAKE)
        add_test(NAME test_kat_frodo_${set}
                 COMMAND test_kat_frodo FrodoKEM-${set})
        set_tests_properties(test_kat_frodo_${set} PROPERTIES
            TIMEOUT 1800 LABELS kat)
    endforeach()
endif()

# Streamlined NTRU Prime against the official NIST round-3 KATs
# (see tests/kat/test_kat_ntruprime.c).
if(PQC_ENABLE_KEM_NTRUPRIME)
    add_executable(test_kat_ntruprime kat/test_kat_ntruprime.c kat/nist_drbg.c)
    target_link_libraries(test_kat_ntruprime PRIVATE pqc_static)
    target_include_directories(test_kat_ntruprime PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_ntruprime COMMAND test_kat_ntruprime)
    set_tests_properties(test_kat_ntruprime PROPERTIES TIMEOUT 1800 LABELS kat)
endif()

# NTRU against the official round 3 KATs (see tests/kat/test_kat_ntru.c).
if(PQC_ENABLE_KEM_NTRU)
    add_executable(test_kat_ntru kat/test_kat_ntru.c kat/nist_drbg.c)
    target_link_libraries(test_kat_ntru PRIVATE pqc_static)
    target_include_directories(test_kat_ntru PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_ntru COMMAND test_kat_ntru)
    set_tests_properties(test_kat_ntru PROPERTIES TIMEOUT 1800 LABELS kat)
endif()

# CROSS against the official CROSS v2.2 KATs (see tests/kat/test_kat_cross.c).
if(PQC_ENABLE_SIG_CROSS)
    add_executable(test_kat_cross kat/test_kat_cross.c kat/nist_drbg.c)
    target_link_libraries(test_kat_cross PRIVATE pqc_static)
    target_include_directories(test_kat_cross PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_cross COMMAND test_kat_cross)
    set_tests_properties(test_kat_cross PROPERTIES TIMEOUT 1800 LABELS kat)
endif()

# UOV against the official round-2 KATs (see tests/kat/test_kat_uov.c).
if(PQC_ENABLE_SIG_UOV)
    add_executable(test_kat_uov kat/test_kat_uov.c kat/nist_drbg.c)
    target_link_libraries(test_kat_uov PRIVATE pqc_static)
    target_include_directories(test_kat_uov PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    # One test per parameter set, so they run in parallel and each has its
    # own time limit (UOV-Vs is about 2 minutes in an MSVC Debug build).
    foreach(set Is III V)
        add_test(NAME test_kat_uov_${set} COMMAND test_kat_uov ${set})
        set_tests_properties(test_kat_uov_${set} PROPERTIES
            TIMEOUT 1800 LABELS kat)
    endforeach()
endif()

# SNOVA against the official SNOVA Round 2 KATs (see tests/kat/test_kat_snova.c).
if(PQC_ENABLE_SIG_SNOVA)
    add_executable(test_kat_snova kat/test_kat_snova.c kat/nist_drbg.c)
    target_link_libraries(test_kat_snova PRIVATE pqc_static)
    target_include_directories(test_kat_snova PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_snova COMMAND test_kat_snova)
    set_tests_properties(test_kat_snova PROPERTIES TIMEOUT 1800 LABELS kat)
endif()

# FN-DSA against the official Falcon round 3 KATs (see
# tests/kat/test_kat_fndsa.c).
if(PQC_ENABLE_SIG_FNDSA)
    add_executable(test_kat_fndsa kat/test_kat_fndsa.c kat/nist_drbg.c)
    target_link_libraries(test_kat_fndsa PRIVATE pqc_static)
    target_include_directories(test_kat_fndsa PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_fndsa COMMAND test_kat_fndsa)
    set_tests_properties(test_kat_fndsa PROPERTIES TIMEOUT 1800 LABELS kat)
endif()

# MAYO against the official MAYO-C round-2 KATs (see tests/kat/test_kat_mayo.c).
if(PQC_ENABLE_SIG_MAYO)
    add_executable(test_kat_mayo kat/test_kat_mayo.c kat/nist_drbg.c)
    target_link_libraries(test_kat_mayo PRIVATE pqc_static)
    target_include_directories(test_kat_mayo PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_mayo COMMAND test_kat_mayo)
    set_tests_properties(test_kat_mayo PROPERTIES TIMEOUT 1800 LABELS kat)
endif()

# Classic McEliece against the official round-4 KATs
# (see tests/kat/test_kat_mceliece.c). One test per parameter set: key
# generation is slow, and in an unoptimized sanitizer build the five sets
# together take far longer than one test's time limit.
if(PQC_ENABLE_KEM_MCELIECE)
    add_executable(test_kat_mceliece kat/test_kat_mceliece.c kat/nist_drbg.c)
    target_link_libraries(test_kat_mceliece PRIVATE pqc_static)
    target_include_directories(test_kat_mceliece PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    foreach(set 348864 460896 6688128 6960119 8192128)
        add_test(NAME test_kat_mceliece_${set} COMMAND test_kat_mceliece ${set})
        set_tests_properties(test_kat_mceliece_${set} PROPERTIES
            TIMEOUT 1800 LABELS kat
            FAIL_REGULAR_EXPRESSION "SKIP|FAIL")
    endforeach()
endif()

# ML-KEM against NIST's ACVP vectors (see tests/kat/test_kat_mlkem.c).
if(PQC_ENABLE_KEM_MLKEM)
    add_executable(test_kat_mlkem kat/test_kat_mlkem.c)
    target_link_libraries(test_kat_mlkem PRIVATE pqc_static)
    target_include_directories(test_kat_mlkem PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_mlkem
             COMMAND test_kat_mlkem ${CMAKE_CURRENT_SOURCE_DIR}/kat/mlkem_acvp.txt)
    set_tests_properties(test_kat_mlkem PROPERTIES
        TIMEOUT 300 LABELS kat SKIP_RETURN_CODE 77)
endif()

# ML-DSA and SLH-DSA against NIST's ACVP vectors (tests/kat/test_kat_sig_acvp.c).
if(PQC_ENABLE_SIG_MLDSA OR PQC_ENABLE_SIG_SLHDSA)
    add_executable(test_kat_sig_acvp kat/test_kat_sig_acvp.c)
    target_link_libraries(test_kat_sig_acvp PRIVATE pqc_static)
    target_include_directories(test_kat_sig_acvp PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
endif()
if(PQC_ENABLE_SIG_MLDSA)
    add_test(NAME test_kat_mldsa
             COMMAND test_kat_sig_acvp ${CMAKE_CURRENT_SOURCE_DIR}/kat/mldsa_acvp.txt)
    set_tests_properties(test_kat_mldsa PROPERTIES
        TIMEOUT 600 LABELS kat SKIP_RETURN_CODE 77)
endif()
# The internal ML-KEM / ML-DSA entry points (seed-based key generation,
# Encaps_internal, Sign_internal, external mu) against NIST's ACVP vectors,
# including the ACVP "internal interface" groups (tests/kat/test_kat_internal_api.c).
if(PQC_ENABLE_KEM_MLKEM OR PQC_ENABLE_SIG_MLDSA)
    add_executable(test_kat_internal_api kat/test_kat_internal_api.c)
    target_link_libraries(test_kat_internal_api PRIVATE pqc_static)
    target_include_directories(test_kat_internal_api PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_internal_api
             COMMAND test_kat_internal_api
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/mlkem_acvp.txt
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/mldsa_acvp.txt
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/mldsa_acvp_internal.txt)
    # Under a second optimised, about four minutes under MSan with origins.
    set_tests_properties(test_kat_internal_api PROPERTIES
        TIMEOUT 1200 LABELS kat SKIP_RETURN_CODE 77)
endif()
if(PQC_ENABLE_SIG_SLHDSA)
    # One signing vector per parameter set here (one pure, one pre-hash):
    # all 456 take minutes even optimised. The CI known-answer job runs
    # the full set (ci.yml). Split into four tests that ctest runs in
    # parallel: as one test, the sanitizer builds needed over 30 minutes.
    foreach(shard RANGE 3)
        add_test(NAME test_kat_slhdsa_${shard}of4
                 COMMAND test_kat_sig_acvp --sample 1 --shard ${shard}/4
                         ${CMAKE_CURRENT_SOURCE_DIR}/kat/slhdsa_acvp.txt)
        set_tests_properties(test_kat_slhdsa_${shard}of4 PROPERTIES
            TIMEOUT 1800 LABELS kat SKIP_RETURN_CODE 77)
    endforeach()
endif()

# SubjectPublicKeyInfo / PKCS#8 key encodings and seed key generation
# against the example keys of RFC 9935, RFC 9881 and RFC 9909
# (tests/kat/test_kat_key_encoding.c). Labelled "kat".
if(PQC_ENABLE_KEM_MLKEM OR PQC_ENABLE_SIG_MLDSA OR PQC_ENABLE_SIG_SLHDSA)
    add_executable(test_kat_key_encoding kat/test_kat_key_encoding.c)
    target_link_libraries(test_kat_key_encoding PRIVATE pqc_static)
    target_include_directories(test_kat_key_encoding PRIVATE ${PQC_INCLUDE_DIRS})
    add_test(NAME test_kat_key_encoding
             COMMAND test_kat_key_encoding
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/key_encoding_rfc.txt)
    set_tests_properties(test_kat_key_encoding PROPERTIES
        TIMEOUT 1800 LABELS kat SKIP_RETURN_CODE 77)
endif()

# LMS typecode checks (RFC 8554) and XMSS against an RFC 8391 vector
# (see tests/kat/test_kat_stateful_hbs.c). Labelled "kat".
if(PQC_ENABLE_SIG_LMS OR PQC_ENABLE_SIG_XMSS)
    add_executable(test_kat_stateful_hbs kat/test_kat_stateful_hbs.c)
    target_link_libraries(test_kat_stateful_hbs PRIVATE pqc_static)
    target_include_directories(test_kat_stateful_hbs PRIVATE ${PQC_INCLUDE_DIRS})
    add_test(NAME test_kat_stateful_hbs
             COMMAND test_kat_stateful_hbs
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/xmss_sha2_10_256_rfc8391.txt)
    set_tests_properties(test_kat_stateful_hbs PROPERTIES
        TIMEOUT 600 LABELS kat SKIP_RETURN_CODE 77)
endif()

# Reserve-then-sign API for LMS and XMSS (pqc_sig_stateful_*, see
# docs/stateful-signatures.md), and the file-backed example built from
# docs/examples/stateful_sign_file.c, run in a scratch directory. Each LMS
# or XMSS signature rebuilds a 2^10-leaf tree, so both are slow under
# MemorySanitizer; their names start with "test_sig", which the MSan jobs
# in ci.yml and security.yml already exclude (as for test_kat_stateful_hbs).
if(PQC_ENABLE_SIG_LMS OR PQC_ENABLE_SIG_XMSS)
    add_executable(test_sig_stateful unit/test_sig_stateful.c)
    target_link_libraries(test_sig_stateful PRIVATE pqc_static)
    target_include_directories(test_sig_stateful PRIVATE ${PQC_INCLUDE_DIRS})
    add_test(NAME test_sig_stateful COMMAND test_sig_stateful)
    # About 3 minutes in an MSVC Debug build (16 signatures, 2 keygens).
    set_tests_properties(test_sig_stateful PROPERTIES
        TIMEOUT 1800 SKIP_RETURN_CODE 77)

    add_executable(stateful_sign_file ../docs/examples/stateful_sign_file.c)
    target_link_libraries(stateful_sign_file PRIVATE pqc_static)
    target_include_directories(stateful_sign_file PRIVATE ${PQC_INCLUDE_DIRS})
    set(PQC_STATEFUL_EXAMPLE_DIR ${CMAKE_CURRENT_BINARY_DIR}/stateful_example)
    file(MAKE_DIRECTORY ${PQC_STATEFUL_EXAMPLE_DIR})
    add_test(NAME test_sig_stateful_example
             COMMAND stateful_sign_file --self-test
             WORKING_DIRECTORY ${PQC_STATEFUL_EXAMPLE_DIR})
    set_tests_properties(test_sig_stateful_example PROPERTIES
        TIMEOUT 600 SKIP_RETURN_CODE 77)
endif()

# LMS verification against the RFC 8554 Appendix F test cases
# (tests/kat/lms_rfc8554.txt). Calls the internal lms_verify_impl(), so it
# needs the source tree and LMS compiled in. Labelled "kat".
if(PQC_ENABLE_SIG_LMS)
    add_executable(test_kat_lms_rfc8554 kat/test_kat_lms_rfc8554.c)
    target_link_libraries(test_kat_lms_rfc8554 PRIVATE pqc_static)
    target_include_directories(test_kat_lms_rfc8554 PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_lms_rfc8554
             COMMAND test_kat_lms_rfc8554
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/lms_rfc8554.txt)
    set_tests_properties(test_kat_lms_rfc8554 PROPERTIES
        TIMEOUT 120 LABELS kat SKIP_RETURN_CODE 77)
endif()

# Project Wycheproof vectors for the hybrids' classical halves: X25519,
# Ed25519, ECDSA P-256 and ECDH P-256 (tests/kat/wycheproof). Needs the
# internal headers. Labelled "kat".
if(PQC_ENABLE_HYBRID)
    add_executable(test_kat_wycheproof kat/test_kat_wycheproof.c)
    target_link_libraries(test_kat_wycheproof PRIVATE pqc_static)
    target_include_directories(test_kat_wycheproof PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_kat_wycheproof
             COMMAND test_kat_wycheproof
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/wycheproof)
    set_tests_properties(test_kat_wycheproof PROPERTIES
        TIMEOUT 300 LABELS kat SKIP_RETURN_CODE 77)
endif()

# The standard hybrids (docs/algorithms/hybrids.md), against published
# vectors. They call the derandomised internals, so they need the source
# tree. Labelled "kat".
#   test_kat_xwing            draft-connolly-cfrg-xwing-kem-11 Appendix C
#   test_kat_composite_mldsa  RFC 10073 Appendix D and E
#   test_kat_tls_hybrid       RFC 10024 groups, built from ACVP ML-KEM,
#                             RFC 7748, CAVP and Wycheproof vectors
if(PQC_ENABLE_HYBRID)
    foreach(t test_kat_xwing test_kat_composite_mldsa test_kat_tls_hybrid)
        add_executable(${t} kat/${t}.c)
        target_link_libraries(${t} PRIVATE pqc_static)
        target_include_directories(${t} PRIVATE
            ${PQC_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    endforeach()
    add_test(NAME test_kat_xwing
             COMMAND test_kat_xwing ${CMAKE_CURRENT_SOURCE_DIR}/kat/xwing_draft11.txt)
    add_test(NAME test_kat_composite_mldsa
             COMMAND test_kat_composite_mldsa
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/composite_mldsa_rfc10073.txt)
    add_test(NAME test_kat_tls_hybrid
             COMMAND test_kat_tls_hybrid
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/mlkem_acvp.txt
                     ${CMAKE_CURRENT_SOURCE_DIR}/kat/wycheproof)
    # test_kat_tls_hybrid does about 900 ML-KEM-768 decapsulations: under
    # a second in a Release build, about 200 s under MemorySanitizer.
    set_tests_properties(test_kat_xwing test_kat_composite_mldsa
                         test_kat_tls_hybrid PROPERTIES
        TIMEOUT 1800 LABELS kat SKIP_RETURN_CODE 77)
endif()

# Security audit regression tests.
# Needs the internal source tree for the address/parameter invariants.
add_executable(test_security_audit unit/test_security_audit.c)
target_link_libraries(test_security_audit PRIVATE pqc_static)
target_include_directories(test_security_audit PRIVATE
    ${PQC_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/../src)
# The XMSS groups link against internal symbols, so they can only be
# built when the algorithm is compiled in.
if(PQC_ENABLE_SIG_XMSS)
    target_compile_definitions(test_security_audit PRIVATE PQC_TEST_XMSS_INTERNALS=1)
endif()
if(PQC_ENABLE_SIG_SLHDSA)
    target_compile_definitions(test_security_audit PRIVATE PQC_TEST_SLHDSA_INTERNALS=1)
endif()
add_test(NAME test_security_audit COMMAND test_security_audit)
# The stateful-signature groups rebuild a full Merkle tree per operation
# (XMSS re-runs treehash on every signature), which is slow enough under
# MemorySanitizer to exceed a 600 s budget. The work is inherent to what
# is being asserted, so allow for it rather than reduce coverage.
set_tests_properties(test_security_audit PROPERTIES TIMEOUT 1800)

# Known-answer tests for the classical half of the hybrid schemes
# (X25519, Ed25519, ECDH/ECDSA P-256) against RFC 7748, RFC 8032,
# RFC 6979 and NIST CAVP vectors. Needs the internal source tree because
# the primitives are not part of the public API, and only exists when the
# hybrid schemes are compiled in.
if(PQC_ENABLE_HYBRID)
    add_executable(test_hybrid_classical unit/test_hybrid_classical.c)
    target_link_libraries(test_hybrid_classical PRIVATE pqc_static)
    target_include_directories(test_hybrid_classical PRIVATE
        ${PQC_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    add_test(NAME test_hybrid_classical COMMAND test_hybrid_classical)
    set_tests_properties(test_hybrid_classical PROPERTIES TIMEOUT 300 LABELS kat)
endif()

# Benchmarks (not added to CTest by default)
if(PQC_BUILD_BENCHMARKS)
    # Common include path for bench_common.h
    set(BENCH_INCLUDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/bench ${PQC_INCLUDE_DIRS})

    # Internal hash headers needed by bench_hash and bench_all
    set(BENCH_INTERNAL_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/../src/core/common/hash)

    add_executable(bench_kem bench/bench_kem.c)
    target_link_libraries(bench_kem PRIVATE pqc_static)
    target_include_directories(bench_kem PRIVATE ${BENCH_INCLUDE_DIRS})

    add_executable(bench_sig bench/bench_sig.c)
    target_link_libraries(bench_sig PRIVATE pqc_static)
    target_include_directories(bench_sig PRIVATE ${BENCH_INCLUDE_DIRS})

    add_executable(bench_hash bench/bench_hash.c)
    target_link_libraries(bench_hash PRIVATE pqc_static)
    target_include_directories(bench_hash PRIVATE ${BENCH_INCLUDE_DIRS} ${BENCH_INTERNAL_DIRS})

    add_executable(bench_all bench/bench_all.c)
    target_link_libraries(bench_all PRIVATE pqc_static)
    target_include_directories(bench_all PRIVATE ${BENCH_INCLUDE_DIRS} ${BENCH_INTERNAL_DIRS})

    # Link math library on non-Windows platforms (for sqrt in stats)
    if(NOT WIN32)
        target_link_libraries(bench_kem PRIVATE m)
        target_link_libraries(bench_sig PRIVATE m)
        target_link_libraries(bench_hash PRIVATE m)
        target_link_libraries(bench_all PRIVATE m)
    endif()

    # Link psapi on Windows for memory tracking
    if(WIN32)
        target_link_libraries(bench_kem PRIVATE psapi)
        target_link_libraries(bench_sig PRIVATE psapi)
        target_link_libraries(bench_hash PRIVATE psapi)
        target_link_libraries(bench_all PRIVATE psapi)
    endif()
endif()

# Interoperability with an independent implementation (OpenSSL >= 3.5).
# Labelled "interop", not "kat": it needs an external OpenSSL, and returns
# 77 (skipped) where that OpenSSL lacks ML-DSA / SLH-DSA.
add_executable(pqc_sig_tool interop/pqc_sig_tool.c interop/interop_io.c)
target_link_libraries(pqc_sig_tool PRIVATE pqc_static)
target_include_directories(pqc_sig_tool PRIVATE ${PQC_INCLUDE_DIRS})
find_package(Python3 COMPONENTS Interpreter QUIET)
find_program(PQC_OPENSSL_EXECUTABLE openssl)
if(Python3_Interpreter_FOUND AND PQC_OPENSSL_EXECUTABLE)
    add_test(NAME test_openssl_interop
             COMMAND ${Python3_EXECUTABLE}
                     ${CMAKE_CURRENT_SOURCE_DIR}/interop/openssl_interop.py
                     $<TARGET_FILE:pqc_sig_tool>
                     --openssl ${PQC_OPENSSL_EXECUTABLE})
    set_tests_properties(test_openssl_interop PROPERTIES
                         TIMEOUT 900 LABELS interop SKIP_RETURN_CODE 77)
endif()

# ML-KEM and its key encodings against OpenSSL >= 3.5, Go's crypto/mlkem
# and liboqs (tests/interop/*_interop.py, .github/workflows/interop.yml).
add_executable(pqc_kem_tool interop/pqc_kem_tool.c interop/interop_io.c)
target_link_libraries(pqc_kem_tool PRIVATE pqc_static)
target_include_directories(pqc_kem_tool PRIVATE ${PQC_INCLUDE_DIRS})
if(Python3_Interpreter_FOUND AND PQC_OPENSSL_EXECUTABLE)
    add_test(NAME test_openssl_kem_interop
             COMMAND ${Python3_EXECUTABLE}
                     ${CMAKE_CURRENT_SOURCE_DIR}/interop/openssl_kem_interop.py
                     $<TARGET_FILE:pqc_kem_tool>
                     --openssl ${PQC_OPENSSL_EXECUTABLE})
    set_tests_properties(test_openssl_kem_interop PROPERTIES
                         TIMEOUT 600 LABELS interop SKIP_RETURN_CODE 77)
endif()

# Constant-time check (ctgrind). Run through tests/ct/run_ctgrind.py, which
# starts one Valgrind process per algorithm; see that script.
if(PQC_ENABLE_CT_TESTING)
    add_executable(test_ct ct/test_ct.c)
    target_link_libraries(test_ct PRIVATE pqc_static)
    target_include_directories(test_ct PRIVATE ${PQC_INCLUDE_DIRS})
endif()

# Statistical timing test (dudect-style Welch t-test; tests/ct/test_dudect.c).
# Not a ctest test: it runs for minutes and its result depends on the
# machine. The weekly "timing" workflow builds and runs it.
option(PQC_BUILD_DUDECT "Build the dudect-style timing test" OFF)
if(PQC_BUILD_DUDECT)
    add_executable(test_dudect ct/test_dudect.c)
    target_link_libraries(test_dudect PRIVATE pqc_static)
    target_include_directories(test_dudect PRIVATE ${PQC_INCLUDE_DIRS})
    if(UNIX)
        target_link_libraries(test_dudect PRIVATE m)
    endif()
endif()

# libFuzzer targets; see tests/fuzz/*.c for the input layouts. Each is also
# registered as a short smoke test (a fixed number of runs from an empty
# corpus) so that a fuzzer build that crashes immediately fails ctest.
#
# OSS-Fuzz and ClusterFuzzLite do not use these targets: .clusterfuzzlite/
# build.sh builds the library and links the same sources with
# $LIB_FUZZING_ENGINE.
if(PQC_BUILD_FUZZERS)
    foreach(fz fuzz_sig_verify fuzz_kem fuzz_key_decode)
        add_executable(${fz} fuzz/${fz}.c)
        target_link_libraries(${fz} PRIVATE pqc_static)
        target_include_directories(${fz} PRIVATE ${PQC_INCLUDE_DIRS})
        target_compile_options(${fz} PRIVATE -fsanitize=fuzzer)
        target_link_options(${fz} PRIVATE -fsanitize=fuzzer)
        add_test(NAME ${fz}_smoke COMMAND ${fz} -runs=2000 -seed=1)
        set_tests_properties(${fz}_smoke PROPERTIES TIMEOUT 1800 LABELS fuzz)
    endforeach()
endif()

# Random number generator: arguments, pqc_set_rng(), and fork safety (a
# child after fork() must never repeat its parent's output). The fork part
# runs on POSIX only.
add_executable(test_rng unit/test_rng.c)
target_link_libraries(test_rng PRIVATE pqc_static)
if(NOT WIN32)
    target_link_libraries(test_rng PRIVATE Threads::Threads)
endif()
target_include_directories(test_rng PRIVATE ${PQC_INCLUDE_DIRS})
add_test(NAME test_rng COMMAND test_rng)
set_tests_properties(test_rng PROPERTIES TIMEOUT 300)

# No secret data left on the stack after keygen, encaps, decaps or signing,
# for every algorithm (docs/zeroization.md). Skipped (77) under ASan, MSan
# and MSVC /RTC, where the stack cannot be inspected this way.
add_executable(test_zeroize unit/test_zeroize.c)
target_link_libraries(test_zeroize PRIVATE pqc_static)
target_include_directories(test_zeroize PRIVATE ${PQC_INCLUDE_DIRS})
add_test(NAME test_zeroize COMMAND test_zeroize)
set_tests_properties(test_zeroize PROPERTIES TIMEOUT 1800 SKIP_RETURN_CODE 77)

# The shared library exports exactly the PQC_API functions and nothing
# internal (C_VISIBILITY_PRESET hidden in the top-level CMakeLists.txt).
# ELF only: reads the dynamic symbol table with nm -D.
if(TARGET pqc_shared AND CMAKE_NM AND CMAKE_SYSTEM_NAME MATCHES "Linux|FreeBSD")
    add_test(NAME test_exported_symbols
             COMMAND ${CMAKE_COMMAND}
                     -DNM=${CMAKE_NM}
                     -DLIB=$<TARGET_FILE:pqc_shared>
                     -DSRC=${CMAKE_CURRENT_SOURCE_DIR}/..
                     -DHYBRID=${PQC_ENABLE_HYBRID}
                     -P ${CMAKE_CURRENT_SOURCE_DIR}/check_exports.cmake)
    set_tests_properties(test_exported_symbols PROPERTIES TIMEOUT 60)
endif()
