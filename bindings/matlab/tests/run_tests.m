% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
%
% Tests for the MATLAB / GNU Octave binding. Build the MEX file first
% (mex/build_mex.m), then from any directory:
%
%   run('<repo>/bindings/matlab/tests/run_tests.m')    % or: run_tests
%
% Any failure raises an error, so `matlab -batch` / `octave --eval` exit
% non-zero.

function run_tests()
    here = fileparts(mfilename('fullpath'));
    addpath(fullfile(here, '..'));          % the +pqc package
    addpath(fullfile(here, '..', 'mex'));   % pqc_mex

    tests = {@test_init, @test_enumeration, @test_mlkem768, ...
             @test_kem_bad_input, @test_mldsa65, @test_lms_stateful, ...
             @test_unknown_algorithm, @test_bad_handle};
    for i = 1:numel(tests)
        name = func2str(tests{i});
        fprintf('%-28s', name);
        tests{i}();
        fprintf('ok\n');
    end
    fprintf('All %d tests passed\n', numel(tests));
end

function test_init()
    assert(pqc.init() == 0, 'pqc_init failed');
    v = pqc.version();
    assert(ischar(v) && ~isempty(regexp(v, '^\d+\.\d+\.\d+', 'once')), ...
           'bad version string');
end

function test_enumeration()
    kems = pqc.kem_algorithms();
    sigs = pqc.sig_algorithms();
    assert(iscellstr(kems) && numel(kems) > 0);
    assert(iscellstr(sigs) && numel(sigs) > 0);
    assert(any(strcmp(kems, 'ML-KEM-768')));
    assert(any(strcmp(sigs, 'ML-DSA-65')));
    assert(any(strcmp(sigs, 'LMS-SHA256-H10')));
end

function test_mlkem768()
    k = pqc.kem('ML-KEM-768');
    assert(k.PublicKeySize == 1184);
    assert(k.SecretKeySize == 2400);
    assert(k.CiphertextSize == 1088);
    assert(k.SharedSecretSize == 32);
    assert(k.SecurityLevel == 3);

    [pk, sk] = k.keygen();
    assert(isa(pk, 'uint8') && numel(pk) == 1184);
    assert(isa(sk, 'uint8') && numel(sk) == 2400);
    [ct, ss] = k.encaps(pk);
    ss2 = k.decaps(ct, sk);
    assert(isequal(ss, ss2), 'shared secrets differ');

    % Implicit rejection: a modified ciphertext decapsulates without
    % error, to an unrelated secret.
    bad = ct;
    bad(1) = bitxor(bad(1), uint8(1));
    ss_bad = k.decaps(bad, sk);
    assert(numel(ss_bad) == 32);
    assert(~isequal(ss_bad, ss), 'tampered ciphertext gave the same secret');
    delete(k);
end

function test_kem_bad_input()
    k = pqc.kem('ML-KEM-768');
    [pk, ~] = k.keygen();
    expect_error(@() k.encaps(pk(1:end-1)), 'pqc:length');
    expect_error(@() k.encaps(double(pk)), 'pqc:type');
end

function test_mldsa65()
    s = pqc.sig('ML-DSA-65');
    assert(~s.IsStateful);
    [pk, sk] = s.keygen();
    assert(numel(pk) == 1952 && numel(sk) == 4032);

    msg = uint8('libpqc-dyber MATLAB binding test');
    signature = s.sign(msg, sk);
    assert(numel(signature) <= s.MaxSignatureSize);
    assert(s.verify(msg, signature, pk), 'valid signature rejected');

    tampered = msg;
    tampered(1) = bitxor(tampered(1), uint8(1));
    assert(~s.verify(tampered, signature, pk), 'tampered message accepted');

    bad_sig = signature;
    bad_sig(1) = bitxor(bad_sig(1), uint8(1));
    assert(~s.verify(msg, bad_sig, pk), 'tampered signature accepted');

    % Text messages are signed as UTF-8; an empty message is allowed.
    assert(s.verify('abc', s.sign('abc', sk), pk));
    empty = zeros(0, 1, 'uint8');
    assert(s.verify(empty, s.sign(empty, sk), pk));
end

function test_lms_stateful()
    s = pqc.sig('LMS-SHA256-H10');
    assert(s.IsStateful);
    [pk, sk0] = s.keygen();
    msg = uint8('stateful message');

    % The stateless entry point refuses a stateful scheme.
    expect_error(@() s.sign(msg, sk0), 'pqc:sign');

    [sig1, sk1] = s.sign_stateful(msg, sk0);
    assert(~isequal(sk1, sk0), 'secret key did not advance');
    [sig2, sk2] = s.sign_stateful(msg, sk1);
    assert(~isequal(sk2, sk1), 'secret key did not advance');
    assert(~isequal(sig1, sig2));
    assert(s.verify(msg, sig1, pk));
    assert(s.verify(msg, sig2, pk));
    assert(~s.verify(uint8('other message'), sig1, pk));
end

function test_unknown_algorithm()
    expect_error(@() pqc.kem('NOT-A-KEM'), 'pqc:unsupported');
    expect_error(@() pqc.sig('NOT-A-SIG'), 'pqc:unsupported');
    expect_error(@() pqc.sig('ML-KEM-768'), 'pqc:unsupported');
end

function test_bad_handle()
    % Forged and wrong-kind handles are refused, not dereferenced.
    expect_error(@() pqc_mex('kem_public_key_size', uint64(12345)), 'pqc:handle');
    k = pqc.kem('ML-KEM-768');
    expect_error(@() pqc_mex('sig_public_key_size', k.Handle), 'pqc:handle');
    h = k.Handle;
    delete(k);
    expect_error(@() pqc_mex('kem_public_key_size', h), 'pqc:handle');
end

function expect_error(fn, id)
    try
        fn();
    catch err
        assert(strcmp(err.identifier, id), ...
               'expected error %s, got %s: %s', id, err.identifier, err.message);
        return;
    end
    error('pqc:test', 'expected error %s, but none was raised', id);
end
