# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Assembly binding: build and run the test programs against an installed
# libpqc (headers in $(PQC_PREFIX)/include, library in $(PQC_PREFIX)/lib).
#
#   make test                       # x86_64 or aarch64, from `uname -m`
#   make test PQC_PREFIX=$HOME/.local CC=clang
#
# `test` checks include/pqc_asm.h against the C headers, then runs the
# test program twice: linked against libpqc.so and against libpqc.a.
# ELF targets (Linux, the BSDs) with the GNU or LLVM assembler.

PQC_PREFIX ?= /usr/local
CC         ?= cc
# Prefix for running the tests, e.g. RUN="qemu-aarch64 -L /usr/aarch64-linux-gnu"
RUN        ?=
ARCH       ?= $(shell uname -m)

ifeq ($(ARCH),x86_64)
SRC := x86_64/pqc_test.S
else ifeq ($(ARCH),amd64)
SRC := x86_64/pqc_test.S
else ifeq ($(ARCH),aarch64)
SRC := aarch64/pqc_test.S
else ifeq ($(ARCH),arm64)
SRC := aarch64/pqc_test.S
else
$(error no assembly test for architecture '$(ARCH)')
endif

PQC_INC  := $(PQC_PREFIX)/include
PQC_LIB  := $(PQC_PREFIX)/lib
ASFLAGS  := -Iinclude -Wa,--fatal-warnings
SHARED_LIBS := -L$(PQC_LIB) -Wl,-rpath,$(PQC_LIB) -lpqc
STATIC_LIBS := $(PQC_LIB)/libpqc.a -lm -lpthread

.PHONY: all test check-constants clean

all: pqc_test pqc_test_static

pqc_test: $(SRC) include/pqc_asm.h
	$(CC) $(ASFLAGS) -o $@ $(SRC) $(SHARED_LIBS)

pqc_test_static: $(SRC) include/pqc_asm.h
	$(CC) $(ASFLAGS) -o $@ $(SRC) $(STATIC_LIBS)

check-constants: check_constants.c include/pqc_asm.h
	$(CC) -std=c11 -Wall -Wextra -Werror -I$(PQC_INC) -fsyntax-only check_constants.c

test: check-constants pqc_test pqc_test_static
	$(RUN) ./pqc_test
	$(RUN) ./pqc_test_static

clean:
	rm -f pqc_test pqc_test_static
