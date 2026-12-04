#if NET
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Security;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// Reading a key file and disposing it leaves no copy of the private part of an Ed25519 or ECDSA key in the memory of
    /// the process, in the form that the readers hold it (as the file has it): an array that a reader or a cipher creates
    /// and abandons without clearing it is found here, also one that never went through <see cref="SensitiveArrays"/>,
    /// which the other tests cannot see.
    /// </summary>
    /// <remarks>
    /// The collector is held off meanwhile, so that nothing is moved. RSA keys are left out: importing their parameters
    /// into the algorithm of the framework leaves copies of the private exponent that are out of reach (measured: three
    /// for each import, also after it is disposed); the decryption that the readers of RSA files share is checked with
    /// <see cref="Security.Cryptography.CipherTest_DecryptLeavesNoCopyInMemory"/>. PKCS#8 files are left out too:
    /// BouncyCastle decodes them into objects of its own.
    /// <para>
    /// What is counted is what one more reading adds (other tests may have left keys of the same file without disposing
    /// them), and the first reading, which gives what to look for, may leave a copy in a buffer that the readers or the
    /// ciphers reuse: the next reading would write the same bytes over it and add nothing. So the other files are read
    /// in between, and the buffer holds another key when the copies are counted.
    /// </para>
    /// </remarks>
    [TestClass]
    public class PrivateKeyFileTest_LeavesNoCopyInMemory : TestBase
    {
        // Enough of the private part to tell it apart from anything else (the scalar of a nistp256 key without its
        // leading zeros may be shorter than 32 bytes).
        private const int PatternLength = 24;

        // The files of the test: each one is checked, and before that the others are read (see the remarks).
        public static IEnumerable<object[]> KeyFiles
        {
            get
            {
                return
                [
                    ["Key.OPENSSH.ED25519.txt", null],
                    ["Key.OPENSSH.ED25519.Encrypted.Aes.256.CTR.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.Aes.128.CBC.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.Aes.128.GCM.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.3Des.CBC.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.ChaCha20.Poly1305.txt", "12345"],
                    ["Key.OPENSSH.ECDSA.Encrypted.txt", "12345"],
                    ["Key.OPENSSH.ECDSA521.Encrypted.Aes.192.CBC.txt", "12345"],
                    ["Key.ECDSA.txt", null],
                    ["Key.ECDSA.Encrypted.txt", "12345"],
                    ["Key.ECDSA384.Encrypted.txt", "12345"],
                    ["Key.PuTTY2.Ed25519.Encrypted.12345.ppk", "12345"],
                    ["Key.PuTTY3.Ed25519.ppk", null],
                    ["Key.PuTTY3.ECDSA.Encrypted.Argon2id.12345.ppk", "12345"],
                ];
            }
        }

        [TestMethod]
        [DynamicData(nameof(KeyFiles))]
        public void OpenAndDispose_LeavesNoCopyOfThePrivatePart(string name, string passPhrase)
        {
            ProcessMemory.SkipUnlessLinux();

            var file = ReadAll(name);
            int before;
            int after;

            var masked = OpenAndDispose(file, passPhrase);

            // In a PuTTY version 2 file, also the key that the pass phrase derives (the first hash of the key
            // derivation): it decrypts the file, and only the pass phrase is needed to compute it.
            var maskedDerivedKey = name.StartsWith("Key.PuTTY2.", StringComparison.Ordinal) && passPhrase is not null ? MaskedPuTTY2DerivedKey(passPhrase) : null;

            // A buffer that a reader or a cipher reuses gets the key of another file (see the remarks).
            foreach (var other in KeyFiles)
            {
                var otherName = (string)other[0];
                if (otherName != name)
                {
                    _ = OpenAndDispose(ReadAll(otherName), (string)other[1]);
                }
            }

            using (PinnedArrayAssert.NoCollections())
            {
                before = Count(masked, maskedDerivedKey);
                _ = OpenAndDispose(file, passPhrase);
                after = Count(masked, maskedDerivedKey);

                Assert.AreEqual(
                    System.Runtime.GCLatencyMode.NoGCRegion,
                    System.Runtime.GCSettings.LatencyMode,
                    "A collection happened while the key was read: what it moved could not be told apart.");
            }

            Assert.AreEqual(before, after, "Reading the key file left a copy of its private part in the memory of the process.");
        }

        // The readers do not rent from PinnedArrayPool today (they create their arrays with PinnedArrayPool.Allocate and
        // clear them through SensitiveArrays): one that did would leave its copy in an array of the pool, and the count
        // above sees it only if the pool clears what is returned to it. This checks that the count sees a copy of the
        // private part in a pooled array, and that the array no longer holds it once it is returned.
        [TestMethod]
        public void PooledArrayWithThePrivatePart_ReturnedToThePool_LeavesNoCopy()
        {
            ProcessMemory.SkipUnlessLinux();

            var masked = OpenAndDispose(ReadAll("Key.OPENSSH.ED25519.txt"), passPhrase: null);
            int before;
            int whileRented;
            int after;

            using (PinnedArrayAssert.NoCollections())
            {
                before = Count(masked, maskedDerivedKey: null);

                var rented = PinnedArrayPool.Rent(PatternLength);
                masked.CopyTo(rented, 0);
                ProcessMemory.Mask(rented.AsSpan(0, PatternLength));
                whileRented = Count(masked, maskedDerivedKey: null);

                PinnedArrayPool.Return(rented);
                after = Count(masked, maskedDerivedKey: null);

                Assert.AreEqual(
                    System.Runtime.GCLatencyMode.NoGCRegion,
                    System.Runtime.GCSettings.LatencyMode,
                    "A collection happened while the copies were counted: what it moved could not be told apart.");
            }

            Assert.AreEqual(before + 1, whileRented, "The copy of the private part in the pooled array was not counted.");
            Assert.AreEqual(before, after, "A pooled array returned with the private part still holds it.");
        }

        // Reads the key file and disposes it; returns its private part, masked.
        private static byte[] OpenAndDispose(byte[] file, string passPhrase)
        {
            using (var stream = new MemoryStream(file))
            using (var keyFile = new PrivateKeyFile(stream, passPhrase))
            {
                return MaskedPrivatePart(keyFile.Key);
            }
        }

        private static int Count(byte[] masked, byte[] maskedDerivedKey)
        {
            return ProcessMemory.CountCopies(masked) + (maskedDerivedKey is null ? 0 : ProcessMemory.CountCopies(maskedDerivedKey));
        }

        // The first bytes of the private part, written straight into a pinned array and masked there.
        private static byte[] MaskedPrivatePart(Key key)
        {
            var masked = PinnedArrayPool.Allocate(PatternLength);

            switch (key)
            {
                case ED25519Key ed25519:
                    ed25519.PrivateKey.AsSpan(0, PatternLength).CopyTo(masked);
                    break;
                case EcdsaKey ecdsa:
                    var scalar = ecdsa.PrivateKey.AsSpan();
                    scalar.Slice(scalar.IndexOfAnyExcept((byte)0), PatternLength).CopyTo(masked);
                    break;
                default:
                    throw new AssertFailedException($"Unexpected key {key.GetType()}.");
            }

            ProcessMemory.Mask(masked);
            return masked;
        }

        // SHA-1 of 0x00000000 and the pass phrase, computed straight into a pinned array and masked there.
        private static byte[] MaskedPuTTY2DerivedKey(string passPhrase)
        {
            var input = PinnedArrayPool.Allocate(4 + passPhrase.Length);
            var masked = PinnedArrayPool.Allocate(SHA1.HashSizeInBytes);

            for (var i = 0; i < passPhrase.Length; i++)
            {
                input[4 + i] = (byte)passPhrase[i];
            }

#pragma warning disable CA5350 // Do Not Use Weak Cryptographic Algorithms; it is the key derivation of the format.
            _ = SHA1.HashData(input, masked);
#pragma warning restore CA5350
            input.AsSpan().Clear();
            ProcessMemory.Mask(masked);
            return masked;
        }

        private static byte[] ReadAll(string name)
        {
            using (var stream = GetData(name))
            using (var memory = new MemoryStream())
            {
                stream.CopyTo(memory);
                return memory.ToArray();
            }
        }
    }
}
#endif
