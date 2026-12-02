function v = version()
%VERSION libpqc version string, e.g. '0.3.2'.
% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
v = pqc_mex('version');
end
