function b = to_bytes(x)
%TO_BYTES Message bytes: uint8 as is, text as UTF-8.
% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
if isa(x, 'string') && numel(x) == 1
    x = char(x);
end
if ischar(x)
    b = unicode2native(x, 'UTF-8');
elseif isa(x, 'uint8')
    b = x;
else
    error('pqc:type', 'Message must be uint8 or text');
end
end
