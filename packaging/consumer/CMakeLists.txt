# libpqc-dyber packaging consumer test
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
#   cmake -S packaging/consumer -B build-consumer -DCMAKE_PREFIX_PATH=<prefix>
#   cmake --build build-consumer && ./build-consumer/consumer
#
# PQC_CONSUMER_STATIC=ON links libpqc-dyber::pqc_static instead of
# libpqc-dyber::pqc (the shared library when one is installed).

cmake_minimum_required(VERSION 3.16)
project(libpqc_consumer LANGUAGES C)

option(PQC_CONSUMER_STATIC "Link the static library" OFF)

find_package(libpqc-dyber CONFIG REQUIRED)
message(STATUS "libpqc-dyber ${libpqc-dyber_VERSION} from ${libpqc-dyber_DIR}")

add_executable(consumer main.c)
if(PQC_CONSUMER_STATIC)
    target_link_libraries(consumer PRIVATE libpqc-dyber::pqc_static)
else()
    target_link_libraries(consumer PRIVATE libpqc-dyber::pqc)
endif()

enable_testing()
add_test(NAME consumer COMMAND consumer)
