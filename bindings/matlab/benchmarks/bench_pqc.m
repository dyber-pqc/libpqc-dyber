% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
%
% MATLAB binding benchmarks for all PQC algorithms.
% Uses tic/toc for timing with statistical reporting.

function bench_pqc(base_iters, filter)
    % bench_pqc(iterations, filter): filter, if given, is a substring an
    % algorithm name must contain (e.g. 'ML-KEM').
    if nargin < 1 || isempty(base_iters)
        base_iters = 100;
    end
    if nargin < 2
        filter = '';
    end
    here = fileparts(mfilename('fullpath'));
    addpath(fullfile(here, '..'), fullfile(here, '..', 'mex'));

    DEFAULT_ITERATIONS = base_iters;
    SLOW_ITERATIONS = 5;
    WARMUP_ITERATIONS = 5;

    pqc.init();

    fprintf('language,algorithm,operation,iterations,');
    fprintf('min_ms,max_ms,mean_ms,median_ms,stddev_ms,ops_per_sec,');
    fprintf('pk_bytes,sk_bytes\n');

    % KEM benchmarks
    kem_names = pqc.kem_algorithms();
    for k = 1:length(kem_names)
        name = kem_names{k};
        iters = adjusted_iters(name, DEFAULT_ITERATIONS, SLOW_ITERATIONS);
        if isempty(strfind(name, filter)), continue; end
        kem = pqc.kem(name);
        pk_size = kem.PublicKeySize;
        sk_size = kem.SecretKeySize;

        % Warmup
        for w = 1:WARMUP_ITERATIONS
            kem.keygen();
        end

        % Keygen
        samples = zeros(1, iters);
        for i = 1:iters
            tic;
            kem.keygen();
            samples(i) = toc * 1000;
        end
        csv_row('matlab', name, 'keygen', iters, compute_stats(samples), pk_size, sk_size);

        % Encaps
        [pk, sk] = kem.keygen();
        for i = 1:iters
            tic;
            kem.encaps(pk);
            samples(i) = toc * 1000;
        end
        csv_row('matlab', name, 'encaps', iters, compute_stats(samples), pk_size, sk_size);

        % Decaps
        [ct, ss] = kem.encaps(pk);
        for i = 1:iters
            tic;
            kem.decaps(ct, sk);
            samples(i) = toc * 1000;
        end
        csv_row('matlab', name, 'decaps', iters, compute_stats(samples), pk_size, sk_size);

        delete(kem);
    end

    % Signature benchmarks
    msg = uint8(mod((0:1023) * 137 + 42, 256));

    sig_names = pqc.sig_algorithms();
    for k = 1:length(sig_names)
        name = sig_names{k};
        iters = adjusted_iters(name, DEFAULT_ITERATIONS, SLOW_ITERATIONS);
        if isempty(strfind(name, filter)), continue; end
        sig = pqc.sig(name);
        pk_size = sig.PublicKeySize;
        sk_size = sig.SecretKeySize;
        stateful = sig.IsStateful;
        if stateful
            iters = min(iters, SLOW_ITERATIONS);
        end

        % Keygen
        samples = zeros(1, iters);
        for i = 1:iters
            tic;
            sig.keygen();
            samples(i) = toc * 1000;
        end
        csv_row('matlab', name, 'keygen', iters, compute_stats(samples), pk_size, sk_size);

        % Sign
        [pk, sk] = sig.keygen();
        for i = 1:iters
            tic;
            [~, sk] = sign_any(sig, stateful, msg, sk);
            samples(i) = toc * 1000;
        end
        csv_row('matlab', name, 'sign(1KB)', iters, compute_stats(samples), pk_size, sk_size);

        % Verify
        [signature, sk] = sign_any(sig, stateful, msg, sk); %#ok<ASGLU>
        for i = 1:iters
            tic;
            sig.verify(msg, signature, pk);
            samples(i) = toc * 1000;
        end
        csv_row('matlab', name, 'verify(1KB)', iters, compute_stats(samples), pk_size, sk_size);

        delete(sig);
    end
end

% Stateful schemes advance the secret key on every signature.
function [signature, sk] = sign_any(sig, stateful, msg, sk)
    if stateful
        [signature, sk] = sig.sign_stateful(msg, sk);
    else
        signature = sig.sign(msg, sk);
    end
end

function iters = adjusted_iters(name, base, slow_max)
    if ~isempty(strfind(name, 'McEliece')) || ~isempty(strfind(name, 'Frodo')) || ...
       ~isempty(strfind(name, 'XMSS')) || ~isempty(strfind(name, 'LMS'))
        iters = min(base, slow_max);
    else
        iters = base;
    end
end

function s = compute_stats(samples)
    sorted = sort(samples);
    n = length(sorted);
    s.min_v = sorted(1);
    s.max_v = sorted(end);
    s.median_v = median(sorted);
    s.mean_v = mean(sorted);
    if n > 1
        s.stddev_v = std(sorted);
    else
        s.stddev_v = 0;
    end
    if s.mean_v > 0
        s.ops = 1000.0 / s.mean_v;
    else
        s.ops = 0;
    end
end

function csv_row(lang, algo, op, iters, s, pk_size, sk_size)
    fprintf('%s,%s,%s,%d,%.6f,%.6f,%.6f,%.6f,%.6f,%.1f,%d,%d\n', ...
        lang, algo, op, iters, ...
        s.min_v, s.max_v, s.mean_v, s.median_v, ...
        s.stddev_v, s.ops, pk_size, sk_size);
end
