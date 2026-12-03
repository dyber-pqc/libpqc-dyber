% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
%
% Signature class. Works in MATLAB and GNU Octave; needs the pqc_mex MEX
% file (see mex/build_mex.m) on the path.

classdef sig < handle
    properties (SetAccess = private)
        Algorithm = ''
        Handle = uint64(0)
    end

    properties (Dependent)
        PublicKeySize
        SecretKeySize
        MaxSignatureSize
        SecurityLevel
        IsStateful
    end

    methods
        function obj = sig(algorithm)
            %SIG Create a Signature context for the specified algorithm.
            %   s = pqc.sig('ML-DSA-65')
            %   Raises pqc:unsupported if the algorithm is not available.
            algorithm = pqc.algorithm_name(algorithm);
            obj.Algorithm = algorithm;
            obj.Handle = pqc_mex('sig_new', algorithm);
            if obj.Handle == 0
                error('pqc:unsupported', 'Unsupported signature algorithm: %s', algorithm);
            end
        end

        function delete(obj)
            if obj.Handle ~= 0
                pqc_mex('sig_free', obj.Handle);
                obj.Handle = uint64(0);
            end
        end

        function sz = get.PublicKeySize(obj)
            sz = pqc_mex('sig_public_key_size', obj.Handle);
        end

        function sz = get.SecretKeySize(obj)
            sz = pqc_mex('sig_secret_key_size', obj.Handle);
        end

        function sz = get.MaxSignatureSize(obj)
            sz = pqc_mex('sig_max_signature_size', obj.Handle);
        end

        function lvl = get.SecurityLevel(obj)
            lvl = pqc_mex('sig_security_level', obj.Handle);
        end

        function tf = get.IsStateful(obj)
            tf = pqc_mex('sig_is_stateful', obj.Handle);
        end

        function [pk, sk] = keygen(obj)
            %KEYGEN Generate a keypair.
            %   [pk, sk] = s.keygen()
            [pk, sk] = pqc_mex('sig_keygen', obj.Handle);
        end

        function signature = sign(obj, message, sk)
            %SIGN Sign a message (uint8 or char) with a stateless scheme.
            %   signature = s.sign(message, sk)
            %   Stateful schemes (LMS, XMSS) must use sign_stateful.
            signature = pqc_mex('sig_sign', obj.Handle, pqc.to_bytes(message), sk);
        end

        function [signature, sk] = sign_stateful(obj, message, sk)
            %SIGN_STATEFUL Sign with a stateful scheme (LMS, XMSS).
            %   [signature, sk] = s.sign_stateful(message, sk)
            %   Returns the advanced secret key. Store it and discard the old
            %   one: signing again with an old key reuses a one-time key.
            [signature, sk] = pqc_mex('sig_sign_stateful', obj.Handle, ...
                                      pqc.to_bytes(message), sk);
        end

        function valid = verify(obj, message, signature, pk)
            %VERIFY Verify a signature; returns a logical.
            %   valid = s.verify(message, signature, pk)
            valid = pqc_mex('sig_verify', obj.Handle, pqc.to_bytes(message), ...
                            signature, pk);
        end
    end
end
