function name = algorithm_name(name)
%ALGORITHM_NAME Validate an algorithm name and return it as a char row.
%   Accepts a character vector or (in MATLAB) a string scalar.
% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
if isa(name, 'string') && numel(name) == 1
    name = char(name);
end
if ~ischar(name) || (~isempty(name) && size(name, 1) ~= 1)
    error('pqc:type', 'Algorithm name must be a character vector');
end
end
