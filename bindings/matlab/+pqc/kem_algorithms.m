function names = kem_algorithms()
%KEM_ALGORITHMS Names of the enabled KEM algorithms (cell array of char).
% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
names = pqc_mex('kem_algorithms');
end
