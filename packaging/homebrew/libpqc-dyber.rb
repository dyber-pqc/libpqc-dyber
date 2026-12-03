# libpqc-dyber Homebrew formula
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# For homebrew-core (Formula/l/libpqc-dyber.rb) or a tap. Set url and
# sha256 to the release tarball when submitting; see packaging/README.md.
class LibpqcDyber < Formula
  desc "Post-quantum cryptography library: ML-KEM, ML-DSA, SLH-DSA and more"
  homepage "https://github.com/dyber-pqc/libpqc-dyber"
  url "https://github.com/dyber-pqc/libpqc-dyber/archive/refs/tags/v0.4.0.tar.gz"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license any_of: ["Apache-2.0", "MIT"]
  head "https://github.com/dyber-pqc/libpqc-dyber.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "pkgconf" => :test

  def install
    args = %w[
      -DPQC_BUILD_SHARED=ON
      -DPQC_BUILD_STATIC=ON
      -DPQC_BUILD_CLI=ON
      -DPQC_CLI_LINK_SHARED=ON
      -DPQC_BUILD_TESTS=OFF
      -DPQC_BUILD_BENCHMARKS=OFF
    ]
    system "cmake", "-S", ".", "-B", "build", *args, *std_cmake_args
    system "cmake", "--build", "build"
    system "cmake", "--install", "build"
  end

  test do
    (testpath/"test.c").write <<~C
      #include <pqc/pqc.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>

      int main(void) {
        PQC_KEM *kem = pqc_kem_new("ML-KEM-768");
        if (kem == NULL) return 1;
        uint8_t *pk = malloc(pqc_kem_public_key_size(kem));
        uint8_t *sk = malloc(pqc_kem_secret_key_size(kem));
        uint8_t *ct = malloc(pqc_kem_ciphertext_size(kem));
        uint8_t *s1 = malloc(pqc_kem_shared_secret_size(kem));
        uint8_t *s2 = malloc(pqc_kem_shared_secret_size(kem));
        int ok = pqc_kem_keygen(kem, pk, sk) == PQC_OK
              && pqc_kem_encaps(kem, ct, s1, pk) == PQC_OK
              && pqc_kem_decaps(kem, s2, ct, sk) == PQC_OK
              && memcmp(s1, s2, pqc_kem_shared_secret_size(kem)) == 0;
        printf("%s\\n", ok ? "ok" : "failed");
        return ok ? 0 : 1;
      }
    C
    flags = shell_output("pkgconf --cflags --libs libpqc").chomp.split
    system ENV.cc, "test.c", "-o", "test", *flags
    assert_equal "ok", shell_output("./test").strip
    assert_match "ML-KEM-768", shell_output("#{bin}/pqc-cli algorithms")
  end
end
