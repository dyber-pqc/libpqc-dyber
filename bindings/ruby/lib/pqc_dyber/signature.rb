# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Signature class.

module PqcDyber
  class Signature
    attr_reader :algorithm

    # Create a Signature instance for the given algorithm.
    #
    # @param algorithm [String] e.g. "ML-DSA-65"
    # @raise [PqcDyber::Error] if algorithm is not supported
    def initialize(algorithm)
      @algorithm = algorithm
      @handle = PqcDyber.pqc_sig_new(algorithm.to_s)
      raise Error, "Unsupported signature algorithm: #{algorithm}" if @handle.null?

      ObjectSpace.define_finalizer(self, self.class._release(@handle))
    end

    def public_key_size
      PqcDyber.pqc_sig_public_key_size(@handle)
    end

    def secret_key_size
      PqcDyber.pqc_sig_secret_key_size(@handle)
    end

    def max_signature_size
      PqcDyber.pqc_sig_max_signature_size(@handle)
    end

    def security_level
      PqcDyber.pqc_sig_security_level(@handle)
    end

    def stateful?
      PqcDyber.pqc_sig_is_stateful(@handle) != 0
    end

    # Generate a keypair.
    #
    # @return [Hash] { public_key: String, secret_key: String }
    def keygen
      pk = FFI::MemoryPointer.new(:uint8, public_key_size)
      sk = FFI::MemoryPointer.new(:uint8, secret_key_size)
      PqcDyber._check(PqcDyber.pqc_sig_keygen(@handle, pk, sk), 'Signature keygen')

      { public_key: pk.read_bytes(public_key_size),
        secret_key: sk.read_bytes(secret_key_size) }
    end

    # Sign a message (stateless schemes).
    #
    # Stateful schemes (LMS, XMSS) must use #sign_stateful, which updates
    # the secret key; calling this on one raises PqcDyber::Error.
    #
    # @param message [String]
    # @param secret_key [String]
    # @return [String] the signature
    def sign(message, secret_key)
      PqcDyber._check_length('secret key', secret_key, secret_key_size)
      sig_buf = FFI::MemoryPointer.new(:uint8, max_signature_size)
      sig_len = FFI::MemoryPointer.new(:size_t)
      sig_len.write(:size_t, max_signature_size)

      msg_buf = PqcDyber._buffer(message)
      sk_buf = PqcDyber._buffer(secret_key)

      rc = PqcDyber.pqc_sig_sign(@handle, sig_buf, sig_len, msg_buf, message.to_s.bytesize, sk_buf)
      PqcDyber._check(rc, 'Signature sign')

      sig_buf.read_bytes(sig_len.read(:size_t))
    end

    # Sign a message with a stateful scheme (LMS, XMSS).
    #
    # Each signature consumes a one-time key, so the secret key changes
    # with every call. The updated key is written back into +secret_key+
    # (which must therefore not be frozen) and must be stored before the
    # signature is released; signing twice with the same key state
    # breaks the scheme's security.
    #
    # @param message [String]
    # @param secret_key [String] updated in place
    # @return [String] the signature
    # @raise [PqcDyber::Error] with ERROR_STATE_EXHAUSTED once all one-time keys are used
    def sign_stateful(message, secret_key)
      PqcDyber._check_length('secret key', secret_key, secret_key_size)
      raise FrozenError, 'secret_key must not be frozen: it is updated by every signature' if secret_key.frozen?

      sig_buf = FFI::MemoryPointer.new(:uint8, max_signature_size)
      sig_len = FFI::MemoryPointer.new(:size_t)
      sig_len.write(:size_t, max_signature_size)

      msg_buf = PqcDyber._buffer(message)
      sk_buf = PqcDyber._buffer(secret_key)

      rc = PqcDyber.pqc_sig_sign_stateful(@handle, sig_buf, sig_len, msg_buf,
                                           message.to_s.bytesize, sk_buf)
      # Hand back whatever state the library left in the buffer, even on
      # failure, so a consumed one-time key is never reused.
      secret_key.replace(sk_buf.read_bytes(secret_key_size))
      PqcDyber._check(rc, 'Stateful sign')

      sig_buf.read_bytes(sig_len.read(:size_t))
    end

    # Verify a signature.
    #
    # @param message [String]
    # @param signature [String]
    # @param public_key [String]
    # @return [Boolean] true if valid
    def verify(message, signature, public_key)
      PqcDyber._check_length('public key', public_key, public_key_size)
      msg_buf = PqcDyber._buffer(message)
      sig_buf = PqcDyber._buffer(signature)
      pk_buf = PqcDyber._buffer(public_key)

      rc = PqcDyber.pqc_sig_verify(@handle, msg_buf, message.to_s.bytesize,
                                   sig_buf, signature.to_s.bytesize, pk_buf)
      rc == OK
    end

    # @private
    def self._release(handle)
      proc { PqcDyber.pqc_sig_free(handle) }
    end
  end
end
