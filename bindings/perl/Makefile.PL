# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT

use ExtUtils::MakeMaker;

# libpqc is found in the compiler's default paths (e.g. after
# `cmake --install` to /usr/local), in a build of this repository
# (../../build), or under PQC_PREFIX (its include/ and lib/).
my @inc  = ('-I../../include', '-I../../build/include');
my @libs = ('-L../../build');
if ($ENV{PQC_PREFIX}) {
    unshift @inc,  "-I$ENV{PQC_PREFIX}/include";
    unshift @libs, "-L$ENV{PQC_PREFIX}/lib";
}

WriteMakefile(
    NAME         => 'Crypt::PQC::Dyber',
    VERSION_FROM => 'lib/Crypt/PQC/Dyber.pm',
    ABSTRACT     => 'Perl bindings for libpqc-dyber post-quantum cryptography library',
    AUTHOR       => 'Dyber, Inc.',
    LICENSE      => 'open_source',
    INC          => join(' ', @inc),
    LIBS         => [join(' ', @libs, '-lpqc')],
    TEST_REQUIRES => { 'Test::More' => '0.88' },
    OBJECT       => 'Dyber$(OBJ_EXT)',
    META_MERGE   => {
        'meta-spec' => { version => 2 },
        resources   => {
            repository => {
                type => 'git',
                url  => 'https://github.com/dyber-pqc/libpqc-dyber.git',
                web  => 'https://github.com/dyber-pqc/libpqc-dyber',
            },
        },
    },
);
