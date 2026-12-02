function names = sig_algorithms()
%SIG_ALGORITHMS Names of the enabled signature algorithms (cell array of char).
% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
names = pqc_mex('sig_algorithms');
end
