# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Checks the dynamic symbol table of the shared library (ELF): it must
# export exactly the functions declared PQC_API, nothing internal.
#
#   cmake -DNM=<nm> -DLIB=<libpqc.so> -DSRC=<source dir> [-DHYBRID=ON|OFF]
#         -P check_exports.cmake
#
# The expected set is read from the headers, the same way the ABI check
# (.github/workflows/abi.yml) does: include/pqc/*.h, plus
# src/core/common/platform.h, whose CPU-feature queries are PQC_API too.

foreach(var NM LIB SRC)
    if(NOT DEFINED ${var})
        message(FATAL_ERROR "check_exports.cmake: ${var} is not set")
    endif()
endforeach()

# ---- Expected: every PQC_API function name -------------------------------
file(GLOB headers "${SRC}/include/pqc/*.h")
list(APPEND headers "${SRC}/src/core/common/platform.h")
set(expected "")
foreach(h ${headers})
    file(STRINGS "${h}" lines REGEX "PQC_API")
    foreach(line ${lines})
        if(line MATCHES "#[ \t]*define")
            continue()
        endif()
        if(line MATCHES "(pqc_[a-z0-9_]+)[ \t]*\\(")
            list(APPEND expected "${CMAKE_MATCH_1}")
        endif()
    endforeach()
endforeach()
list(REMOVE_DUPLICATES expected)
list(LENGTH expected n_expected)
if(n_expected LESS 40)
    message(FATAL_ERROR "found only ${n_expected} PQC_API functions in the headers; "
                        "the header parsing is broken")
endif()

# ---- Actual: defined global symbols in the dynamic symbol table ----------
execute_process(
    COMMAND "${NM}" -D --defined-only "${LIB}"
    OUTPUT_VARIABLE nm_out
    RESULT_VARIABLE nm_rc)
if(NOT nm_rc EQUAL 0)
    message(FATAL_ERROR "${NM} -D failed on ${LIB}")
endif()
string(REPLACE "\n" ";" nm_lines "${nm_out}")
set(exported "")
foreach(line ${nm_lines})
    # "<address> <type> <name>[@version]"; upper-case types are global.
    # A (absolute) covers linker symbols such as _edata and __bss_start.
    if(line MATCHES "^[0-9a-fA-F]* ([BDGRSTVWi]) ([^ @]+)")
        list(APPEND exported "${CMAKE_MATCH_2}")
    endif()
endforeach()
list(LENGTH exported n_exported)

# Toolchain-provided entries some linkers put in .dynsym.
set(toolchain_syms _init _fini)

set(unexpected "")
foreach(sym ${exported})
    list(FIND expected "${sym}" idx)
    list(FIND toolchain_syms "${sym}" tidx)
    # Sanitizer builds export the runtime's own symbols (__msan_*,
    # __asan_*, ...) from every instrumented shared object.
    if(idx EQUAL -1 AND tidx EQUAL -1 AND
       NOT sym MATCHES "^__(asan|msan|tsan|ubsan|lsan|hwasan|sanitizer)_")
        list(APPEND unexpected "${sym}")
    endif()
endforeach()

set(missing "")
foreach(sym ${expected})
    if(sym MATCHES "^pqc_hybrid_" AND NOT HYBRID)
        continue()      # not built without PQC_ENABLE_HYBRID
    endif()
    list(FIND exported "${sym}" idx)
    if(idx EQUAL -1)
        list(APPEND missing "${sym}")
    endif()
endforeach()

message(STATUS "${n_expected} PQC_API functions declared, ${n_exported} symbols exported")
set(failed FALSE)
if(unexpected)
    list(LENGTH unexpected n)
    string(REPLACE ";" "\n  " text "${unexpected}")
    message("Exported but not PQC_API (${n}):\n  ${text}")
    set(failed TRUE)
endif()
if(missing)
    list(LENGTH missing n)
    string(REPLACE ";" "\n  " text "${missing}")
    message("PQC_API but not exported (${n}):\n  ${text}")
    set(failed TRUE)
endif()
if(failed)
    message(FATAL_ERROR "the shared library's exports do not match the public API")
endif()
message(STATUS "exports match the public API")
