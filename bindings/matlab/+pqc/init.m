function status = init()
%INIT Initialise libpqc (idempotent). Returns the status code; 0 is success.
%   The MEX file also initialises the library on first use.
% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
status = pqc_mex('init');
end
