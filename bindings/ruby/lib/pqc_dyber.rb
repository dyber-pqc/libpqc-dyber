# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Main module for pqc-dyber Ruby bindings.

require 'ffi'

module PqcDyber
  extend FFI::Library

  # Raised for any failure reported by libpqc: an unknown or disabled
  # algorithm, a key or ciphertext of the wrong length, or a non-zero
  # status from the C library. A RuntimeError, so existing rescue clauses
  # keep working.
  class Error < RuntimeError; end

  # Status codes (include/pqc/common.h).
  OK                         = 0
  ERROR                      = -1
  ERROR_INVALID_ARGUMENT     = -2
  ERROR_ALLOC                = -3
  ERROR_NOT_SUPPORTED        = -4
  ERROR_INVALID_KEY          = -5
  ERROR_VERIFICATION_FAILED  = -6
  ERROR_DECAPSULATION_FAILED = -7
  ERROR_RNG_FAILED           = -8
  ERROR_BUFFER_TOO_SMALL     = -9
  ERROR_INTERNAL             = -10
  ERROR_STATE_EXHAUSTED      = -11

  # PQC_LIB_PATH names the shared library explicitly; otherwise the
  # platform's loader looks for libpqc in its usual places.
  lib_names = []
  lib_names << ENV['PQC_LIB_PATH'] if ENV['PQC_LIB_PATH'] && !ENV['PQC_LIB_PATH'].empty?
  lib_names += case RbConfig::CONFIG['host_os']
               when /mswin|mingw|cygwin/ then ['pqc']
               when /darwin/ then ['libpqc.dylib', 'pqc']
               else ['libpqc.so', 'libpqc.so.0']
               end

  ffi_lib lib_names

  # Version
  attach_function :pqc_version, [], :string
  attach_function :pqc_version_major, [], :int
  attach_function :pqc_version_minor, [], :int
  attach_function :pqc_version_patch, [], :int

  # Lifecycle
  attach_function :pqc_init, [], :int
  attach_function :pqc_cleanup, [], :void

  # Status
  attach_function :pqc_status_string, [:int], :string

  # Algorithm enumeration
  attach_function :pqc_kem_algorithm_count, [], :int
  attach_function :pqc_kem_algorithm_name, [:int], :string
  attach_function :pqc_kem_is_enabled, [:string], :int
  attach_function :pqc_sig_algorithm_count, [], :int
  attach_function :pqc_sig_algorithm_name, [:int], :string
  attach_function :pqc_sig_is_enabled, [:string], :int

  # KEM context
  attach_function :pqc_kem_new, [:string], :pointer
  attach_function :pqc_kem_free, [:pointer], :void
  attach_function :pqc_kem_algorithm, [:pointer], :string
  attach_function :pqc_kem_public_key_size, [:pointer], :size_t
  attach_function :pqc_kem_secret_key_size, [:pointer], :size_t
  attach_function :pqc_kem_ciphertext_size, [:pointer], :size_t
  attach_function :pqc_kem_shared_secret_size, [:pointer], :size_t
  attach_function :pqc_kem_security_level, [:pointer], :int
  attach_function :pqc_kem_keygen, [:pointer, :pointer, :pointer], :int
  attach_function :pqc_kem_encaps, [:pointer, :pointer, :pointer, :pointer], :int
  attach_function :pqc_kem_decaps, [:pointer, :pointer, :pointer, :pointer], :int

  # Signature context
  attach_function :pqc_sig_new, [:string], :pointer
  attach_function :pqc_sig_free, [:pointer], :void
  attach_function :pqc_sig_algorithm, [:pointer], :string
  attach_function :pqc_sig_public_key_size, [:pointer], :size_t
  attach_function :pqc_sig_secret_key_size, [:pointer], :size_t
  attach_function :pqc_sig_max_signature_size, [:pointer], :size_t
  attach_function :pqc_sig_security_level, [:pointer], :int
  attach_function :pqc_sig_is_stateful, [:pointer], :int
  attach_function :pqc_sig_keygen, [:pointer, :pointer, :pointer], :int
  attach_function :pqc_sig_sign, [:pointer, :pointer, :pointer, :pointer, :size_t, :pointer], :int
  attach_function :pqc_sig_verify, [:pointer, :pointer, :size_t, :pointer, :size_t, :pointer], :int
  attach_function :pqc_sig_sign_stateful, [:pointer, :pointer, :pointer, :pointer, :size_t, :pointer], :int

  # Initialize the library on load
  rc = pqc_init
  raise Error, "Failed to initialize libpqc: #{pqc_status_string(rc)}" unless rc == OK

  # Convenience methods

  def self.version
    pqc_version
  end

  def self.kem_algorithms
    count = pqc_kem_algorithm_count
    (0...count).map { |i| pqc_kem_algorithm_name(i) }
  end

  def self.sig_algorithms
    count = pqc_sig_algorithm_count
    (0...count).map { |i| pqc_sig_algorithm_name(i) }
  end

  # @private Copy a binary String into native memory. Always allocates at
  # least one byte, so an empty String still yields a non-NULL pointer.
  def self._buffer(data)
    data = data.to_s.b
    buf = FFI::MemoryPointer.new(:uint8, [data.bytesize, 1].max)
    buf.put_bytes(0, data) unless data.empty?
    buf
  end

  # @private Raise unless +data+ is exactly +size+ bytes long.
  def self._check_length(what, data, size)
    return if data.to_s.bytesize == size

    raise Error, "#{what} must be #{size} bytes, got #{data.to_s.bytesize}"
  end

  # @private Raise Error for a non-zero status.
  def self._check(rc, what)
    raise Error, "#{what} failed: #{pqc_status_string(rc)}" unless rc == OK
  end
end

require_relative 'pqc_dyber/kem'
require_relative 'pqc_dyber/signature'
