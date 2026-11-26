#if NET
using System;
using System.Security.Cryptography;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Security.Cryptography;
using Renci.SshNet.Security.Cryptography.Ciphers;
using Renci.SshNet.Tests.Common;

#pragma warning disable CA5350 // Do Not Use Weak Cryptographic Algorithms; 3DES is one of the ciphers of key files.

namespace Renci.SshNet.Tests.Classes.Security.Cryptography
{
    /// <summary>
    /// A decryption into an array of the caller (the pinned array where the readers of key files put the private section)
    /// leaves no other copy of the plaintext in the memory of the process: once that array is cleared, the plaintext is
    /// nowhere. This covers the ciphers of the key files, with and without padding, a partial block of a feedback mode and
    /// the decryption of the base class for the ciphers that do not write into the array of the caller themselves.
    /// </summary>
    /// <remarks>
    /// The plaintext is that of random bytes (or, with padding, of random bytes made to decrypt to valid padding), so that
    /// the test does not encrypt it, which would leave copies of its own; for the authenticated ciphers it is random bytes
    /// written straight into a pinned array and encrypted from there. The collector is held off meanwhile, so that nothing
    /// is moved.
    /// </remarks>
    [TestClass]
    public class CipherTest_DecryptLeavesNoCopyInMemory
    {
        // Enough of the plaintext to tell it apart from anything else.
        private const int PatternLength = 24;

        [TestMethod]
        [DataRow("AES-CBC")]
        [DataRow("AES-CTR")]
        [DataRow("AES-CBC with PKCS#7")]
        [DataRow("AES-OFB")]
        [DataRow("3DES-CBC")]
        [DataRow("3DES-CBC with PKCS#7")]
        [DataRow("3DES-CFB, partial block")]
        [DataRow("AES-GCM")]
        [DataRow("ChaCha20-Poly1305")]
        [DataRow("AES-CFB, partial block")]
        [DataRow("AES-OFB, partial block, into an array of its own")]
        [DataRow("AES-CTR, partial block, into an array of its own")]
        public void Decrypt_IntoTheArrayOfTheCaller_LeavesNoOtherCopyOfThePlaintext(string cipherName)
        {
            ProcessMemory.SkipUnlessLinux();

            int copies;

            using (PinnedArrayAssert.NoCollections())
            {
                var masked = DecryptAndClear(cipherName);

                copies = ProcessMemory.CountCopies(masked);

                Assert.AreEqual(
                    System.Runtime.GCLatencyMode.NoGCRegion,
                    System.Runtime.GCSettings.LatencyMode,
                    "A collection happened during the decryption: what it moved could not be told apart.");
            }

            Assert.AreEqual(0, copies, "The plaintext is still in the memory of the process after the array of the caller was cleared.");
        }

        // Decrypts into a pinned array, keeps the start of the plaintext masked and clears that array.
        private static byte[] DecryptAndClear(string cipherName)
        {
            var key = Random(32);
            var iv = Random(16);
            byte[] input;
            int length;
            Cipher cipher;

            // The ciphers decrypt into the array of the caller; these decrypt into an array of their own, which is then the
            // one to clear.
            var isIntoItsOwnArray = cipherName.EndsWith(", into an array of its own", StringComparison.Ordinal);

            switch (cipherName)
            {
                case "AES-CBC":
                    (input, length, cipher) = (Random(64), 64, new AesCipher(key, iv, AesCipherMode.CBC, pkcs7Padding: false));
                    break;
                case "AES-CTR":
                    (input, length, cipher) = (Random(64), 64, new AesCipher(key, iv, AesCipherMode.CTR, pkcs7Padding: false));
                    break;
                case "AES-CBC with PKCS#7":
                    (input, length, cipher) = (WithValidPadding(Random(64), 16, block => DecryptBlock(Aes.Create(), key, block)), 64, new AesCipher(key, iv, AesCipherMode.CBC, pkcs7Padding: true));
                    break;
                case "AES-OFB":
                    (input, length, cipher) = (Random(64), 64, new AesCipher(key, iv, AesCipherMode.OFB, pkcs7Padding: false));
                    break;
                case "3DES-CBC":
                    (input, length, cipher) = (Random(64), 64, new TripleDesCipher(key.AsSpan(0, 24).ToArray(), iv, System.Security.Cryptography.CipherMode.CBC, pkcs7Padding: false));
                    break;
                case "3DES-CBC with PKCS#7":
                    (input, length, cipher) = (WithValidPadding(Random(64), 8, block => DecryptBlock(TripleDES.Create(), key.AsSpan(0, 24).ToArray(), block)), 64, new TripleDesCipher(key.AsSpan(0, 24).ToArray(), iv, System.Security.Cryptography.CipherMode.CBC, pkcs7Padding: true));
                    break;
                case "3DES-CFB, partial block":
                    (input, length, cipher) = (Random(61), 61, new TripleDesCipher(key.AsSpan(0, 24).ToArray(), iv, System.Security.Cryptography.CipherMode.CFB, pkcs7Padding: false));
                    break;
                case "AES-GCM":
                    (input, length, cipher) = (Encrypted(new AesGcmCipher(key, iv, aadLength: 0), 64), 64, new AesGcmCipher(key, iv, aadLength: 0));
                    break;
                case "ChaCha20-Poly1305":
                    (input, length, cipher) = (Encrypted(new ChaCha20Poly1305Cipher(key, aadLength: 0), 64), 64, new ChaCha20Poly1305Cipher(key, aadLength: 0));
                    break;
                case "AES-CFB, partial block":
                    (input, length, cipher) = (Random(61), 61, new AesCipher(key, iv, AesCipherMode.CFB, pkcs7Padding: false));
                    break;
                case "AES-OFB, partial block, into an array of its own":
                    (input, length, cipher) = (Random(61), 61, new AesCipher(key, iv, AesCipherMode.OFB, pkcs7Padding: false));
                    break;
                case "AES-CTR, partial block, into an array of its own":
                    (input, length, cipher) = (Random(61), 61, new AesCipher(key, iv, AesCipherMode.CTR, pkcs7Padding: false));
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(cipherName));
            }

            var plaintext = isIntoItsOwnArray ? null : PinnedArrayPool.Allocate(length);
            var masked = PinnedArrayPool.Allocate(PatternLength);

            try
            {
                if (isIntoItsOwnArray)
                {
                    plaintext = cipher.Decrypt(input, 0, length);
                    Assert.HasCount(length, plaintext);
                }
                else
                {
                    _ = cipher.Decrypt(input, 0, length, plaintext, 0);
                }

                plaintext.AsSpan(0, PatternLength).CopyTo(masked);
                ProcessMemory.Mask(masked);
            }
            finally
            {
                plaintext?.AsSpan().Clear();

                if (cipher is IDisposable disposable)
                {
                    disposable.Dispose();
                }
            }

            return masked;
        }

        // Random bytes, written straight into a pinned array.
        private static byte[] Random(int length)
        {
            var bytes = PinnedArrayPool.Allocate(length);
            System.Random.Shared.NextBytes(bytes);
            return bytes;
        }

        // Random ciphertext whose last block decrypts, in CBC, to a whole block of padding: the block before it is the
        // decryption of the last one with that padding added. The plaintext of the blocks before is still random.
        private static byte[] WithValidPadding(byte[] ciphertext, int blockSize, Func<byte[], byte[]> decryptBlock)
        {
            var last = ciphertext.AsSpan(ciphertext.Length - blockSize).ToArray();
            var decrypted = decryptBlock(last);

            for (var i = 0; i < blockSize; i++)
            {
                ciphertext[ciphertext.Length - (2 * blockSize) + i] = (byte)(decrypted[i] ^ blockSize);
            }

            return ciphertext;
        }

        private static byte[] DecryptBlock(SymmetricAlgorithm algorithm, byte[] key, byte[] block)
        {
            using (algorithm)
            {
                algorithm.Key = key;
                return algorithm.DecryptEcb(block, PaddingMode.None);
            }
        }

        // Random plaintext in a pinned array, encrypted with the tag after it; the plaintext is cleared.
        private static byte[] Encrypted(Cipher cipher, int length)
        {
            var plaintext = Random(length);
            var ciphertext = PinnedArrayPool.Allocate(length + cipher.TagSize);

            try
            {
                _ = cipher.Encrypt(plaintext, 0, length, ciphertext, 0);
                return ciphertext;
            }
            finally
            {
                plaintext.AsSpan().Clear();

                if (cipher is IDisposable disposable)
                {
                    disposable.Dispose();
                }
            }
        }
    }
}
#endif
