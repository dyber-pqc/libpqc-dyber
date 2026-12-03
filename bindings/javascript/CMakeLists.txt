# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Node-API addon, built by cmake-js (`npm install` runs `cmake-js compile`).
#
# libpqc is compiled from source and linked statically into the addon, so
# the package needs no system-wide libpqc. The sources come from the copy
# vendored into this package at libpqc/ (the npm tarball carries one;
# scripts/vendor-libpqc.js creates it on `npm pack`), else from the
# repository root two directories up (a git checkout).

cmake_minimum_required(VERSION 3.16)
cmake_policy(SET CMP0091 NEW)
cmake_policy(SET CMP0042 NEW)

project(pqc_addon LANGUAGES C)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/libpqc/CMakeLists.txt")
    set(PQC_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/libpqc")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../include/pqc/pqc.h")
    get_filename_component(PQC_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
else()
    message(FATAL_ERROR "libpqc sources not found: expected "
            "${CMAKE_CURRENT_SOURCE_DIR}/libpqc or the repository root")
endif()
message(STATUS "@dyber/pqc: building libpqc from ${PQC_SOURCE_DIR}")

# Only the static library; it ends up inside a shared object, hence PIC.
set(PQC_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(PQC_BUILD_STATIC ON CACHE BOOL "" FORCE)
set(PQC_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(PQC_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(PQC_BUILD_CLI OFF CACHE BOOL "" FORCE)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
add_subdirectory("${PQC_SOURCE_DIR}" libpqc EXCLUDE_FROM_ALL)

add_library(pqc_addon SHARED src/addon.c ${CMAKE_JS_SRC})
set_target_properties(pqc_addon PROPERTIES PREFIX "" SUFFIX ".node"
                      C_STANDARD 11 C_STANDARD_REQUIRED ON)
target_include_directories(pqc_addon PRIVATE ${CMAKE_JS_INC})
target_compile_definitions(pqc_addon PRIVATE
    NAPI_VERSION=8 NODE_GYP_MODULE_NAME=pqc_addon)
target_link_libraries(pqc_addon PRIVATE pqc_static ${CMAKE_JS_LIB})

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Keep libpqc's symbols private to the addon, so another copy of
    # libpqc loaded into the same process cannot interpose on them.
    target_link_options(pqc_addon PRIVATE "LINKER:--exclude-libs,ALL")
endif()

if(MSVC AND CMAKE_JS_NODELIB_DEF AND CMAKE_JS_NODELIB_TARGET)
    # Generate node.lib from the Node-API definitions file.
    execute_process(COMMAND ${CMAKE_AR} /def:${CMAKE_JS_NODELIB_DEF}
                    /out:${CMAKE_JS_NODELIB_TARGET} ${CMAKE_STATIC_LINKER_FLAGS})
endif()
