// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Binding smoke tests shared by every language binding: init,
// enumeration, ML-KEM-768 with a tampered ciphertext, ML-DSA-65 with a
// tampered message, LMS-SHA256-H10 stateful signing and the
// unknown-algorithm error path.

using System;
using System.Linq;
using System.Text;
using Dyber.PQC;
using Xunit;

namespace Dyber.PQC.Tests
{
    public class CoreTests
    {
        public CoreTests()
        {
            Algorithm.Init();
        }

        [Fact]
        public void InitAndVersion()
        {
            Algorithm.Init(); // idempotent
            string v = Algorithm.GetVersion();
            Assert.Equal(2, v.Count(c => c == '.'));
        }

        [Fact]
        public void Enumeration()
        {
            var kems = Algorithm.GetKemAlgorithms();
            var sigs = Algorithm.GetSignatureAlgorithms();
            Assert.NotEmpty(kems);
            Assert.NotEmpty(sigs);
            Assert.Contains("ML-KEM-768", kems);
            Assert.Contains("ML-DSA-65", sigs);
            Assert.Contains("LMS-SHA256-H10", sigs);
            Assert.True(Algorithm.IsKemEnabled(Algorithm.MlKem768));
            Assert.False(Algorithm.IsKemEnabled("No-Such-KEM"));
        }

        [Fact]
        public void MlKem768RoundTripAndTamper()
        {
            using var kem = new KEM("ML-KEM-768");
            // FIPS 203, Table 3.
            Assert.Equal(1184, kem.PublicKeySize);
            Assert.Equal(2400, kem.SecretKeySize);
            Assert.Equal(1088, kem.CiphertextSize);
            Assert.Equal(32, kem.SharedSecretSize);

            var (pk, sk) = kem.Keygen();
            var (ct, ss) = kem.Encaps(pk);
            Assert.Equal(ss, kem.Decaps(ct, sk));

            // Implicit rejection: decapsulation succeeds with a different secret.
            byte[] bad = (byte[])ct.Clone();
            bad[0] ^= 0x01;
            Assert.NotEqual(ss, kem.Decaps(bad, sk));

            Assert.Throws<ArgumentException>(() => kem.Decaps(ct.Take(ct.Length - 1).ToArray(), sk));
        }

        [Fact]
        public void MlDsa65TamperedMessage()
        {
            using var sig = new Signature("ML-DSA-65");
            Assert.Equal(1952, sig.PublicKeySize);
            Assert.Equal(4032, sig.SecretKeySize);
            Assert.Equal(3309, sig.MaxSignatureSize);
            Assert.False(sig.IsStateful);

            var (pk, sk) = sig.Keygen();
            byte[] msg = Encoding.UTF8.GetBytes("libpqc binding test");
            byte[] s = sig.Sign(msg, sk);
            Assert.True(sig.Verify(msg, s, pk));
            Assert.False(sig.Verify(Encoding.UTF8.GetBytes("libpqc binding tesT"), s, pk));

            byte[] s0 = sig.Sign(Array.Empty<byte>(), sk);
            Assert.True(sig.Verify(Array.Empty<byte>(), s0, pk));
            Assert.False(sig.Verify(msg, Array.Empty<byte>(), pk));
        }

        [Fact]
        public void LmsSha256H10Stateful()
        {
            using var sig = new Signature("LMS-SHA256-H10");
            Assert.True(sig.IsStateful);
            var (pk, sk) = sig.Keygen();
            byte[] msg = Encoding.UTF8.GetBytes("stateful message");

            // The stateless entry point refuses a stateful scheme.
            Assert.Throws<InvalidOperationException>(() => sig.Sign(msg, sk));

            byte[] before = (byte[])sk.Clone();
            byte[] s1 = sig.SignStateful(msg, sk);
            Assert.NotEqual(before, sk);
            byte[] mid = (byte[])sk.Clone();
            byte[] s2 = sig.SignStateful(msg, sk);
            Assert.NotEqual(mid, sk);
            Assert.NotEqual(s1, s2);
            Assert.True(sig.Verify(msg, s1, pk));
            Assert.True(sig.Verify(msg, s2, pk));
            Assert.False(sig.Verify(Encoding.UTF8.GetBytes("other message"), s1, pk));

            // A stateless scheme refuses the stateful entry point.
            using var mldsa = new Signature("ML-DSA-65");
            var (_, dsk) = mldsa.Keygen();
            Assert.Throws<InvalidOperationException>(() => mldsa.SignStateful(msg, dsk));
        }

        [Fact]
        public void UnknownAlgorithm()
        {
            Assert.Throws<ArgumentException>(() => new KEM("No-Such-KEM"));
            Assert.Throws<ArgumentException>(() => new Signature("No-Such-Signature"));
        }
    }
}
