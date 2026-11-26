#nullable enable
using System;
using System.Numerics;
using System.Security.Cryptography;

using Renci.SshNet.Common;
using Renci.SshNet.Security;
using Renci.SshNet.Security.Cryptography.Ciphers;

using CipherMode = System.Security.Cryptography.CipherMode;

namespace Renci.SshNet
{
    public partial class PrivateKeyFile
    {
        private sealed class SSHCOM : IPrivateKeyParser
        {
            private readonly byte[] _data;
            private readonly byte[]? _passPhrase;
            private readonly SensitiveArrays _sensitive;

            /// <param name="data">The decoded key file.</param>
            /// <param name="passPhrase">The pass phrase in UTF-8, or <see langword="null"/>.</param>
            /// <param name="sensitive">Where the arrays with key material are created or added, to be cleared.</param>
            public SSHCOM(byte[] data, byte[]? passPhrase, SensitiveArrays sensitive)
            {
                _data = data;
                _passPhrase = passPhrase;
                _sensitive = sensitive;
            }

            public Key Parse()
            {
                using var dataReader = new SshDataStream(_data);
                var magicNumber = dataReader.ReadUInt32();
                if (magicNumber != 0x3f6ff9eb)
                {
                    throw new SshException("Invalid SSH2 private key.");
                }

                _ = dataReader.ReadUInt32(); // Read total bytes length including magic number
                var keyType = dataReader.ReadString(SshData.Ascii);
                var ssh2CipherName = dataReader.ReadString(SshData.Ascii);
                var blobSize = (int)dataReader.ReadUInt32();

                byte[] keyData;
                if (ssh2CipherName == "none")
                {
                    keyData = _sensitive.Copy("private section", dataReader.ReadSegment(blobSize));
                }
                else if (ssh2CipherName == "3des-cbc")
                {
                    if (_passPhrase is null || _passPhrase.Length == 0)
                    {
                        throw new SshPassPhraseNullOrEmptyException("Private key is encrypted but passphrase is empty.");
                    }

                    var key = GetCipherKey(_passPhrase, 192 / 8, _sensitive);
                    using var ssh2Сipher = new TripleDesCipher(key, new byte[8], CipherMode.CBC, pkcs7Padding: false);

                    // Straight into a pinned array.
                    var encrypted = dataReader.ReadSegment(blobSize);
                    keyData = _sensitive.Allocate("private section", blobSize);
                    _ = ssh2Сipher.Decrypt(encrypted.Array!, encrypted.Offset, encrypted.Count, keyData, 0);
                }
                else
                {
                    throw new SshException(string.Format("Cipher method '{0}' is not supported.", ssh2CipherName));
                }

                using var keyReader = new SshDataStream(keyData);

                var decryptedLength = keyReader.ReadUInt32();

                if (decryptedLength > blobSize - 4)
                {
                    throw new SshException("Invalid passphrase.");
                }

                if (keyType.Contains("rsa", StringComparison.Ordinal))
                {
                    var exponent = ReadBigIntWithBits(keyReader, _sensitive);
                    var d = ReadBigIntWithBits(keyReader, _sensitive);
                    var modulus = ReadBigIntWithBits(keyReader, _sensitive);
                    var inverseQ = ReadBigIntWithBits(keyReader, _sensitive);
                    var q = ReadBigIntWithBits(keyReader, _sensitive);
                    var p = ReadBigIntWithBits(keyReader, _sensitive);
                    return new RsaKey(modulus, exponent, d, p, q, inverseQ);
                }

                throw new NotSupportedException(string.Format("Key type '{0}' is not supported.", keyType));

                // Reads next mpint where length is specified in bits. The BigInteger cannot be cleared; the pinned copy it is
                // read from is.
                static BigInteger ReadBigIntWithBits(SshDataStream reader, SensitiveArrays sensitive)
                {
                    var numBits = (int)reader.ReadUInt32();

                    var numBytes = (numBits + 7) / 8;

                    return sensitive.Copy("private", reader.ReadSegment(numBytes)).ToBigInteger2();
                }
            }

            // MD5 of the pass phrase, then of the pass phrase and the previous hash, until there are 'length' bytes. The input
            // of each hash and its output go in one array each of 'sensitive'.
            private static byte[] GetCipherKey(byte[] passphrase, int length, SensitiveArrays sensitive)
            {
                const int HashLength = 16;
                var cipherKey = sensitive.Allocate("cipher key", length);
                var input = sensitive.Allocate("kdf input", passphrase.Length + HashLength);
                var hash = sensitive.Allocate("kdf", HashLength);
                Buffer.BlockCopy(passphrase, 0, input, 0, passphrase.Length);

#pragma warning disable CA1850 // Prefer static HashData method; We'll reuse the object on lower targets.
                using (var md5 = MD5.Create())
                {
                    // The first hash is of the pass phrase alone; the next ones, of the pass phrase and the previous hash.
                    HashInto(md5, input, 0, passphrase.Length, hash);
                    var filled = CopyInto(hash, cipherKey, 0);

                    while (filled < length)
                    {
                        Buffer.BlockCopy(hash, 0, input, passphrase.Length, HashLength);
                        HashInto(md5, input, 0, input.Length, hash);
                        filled += CopyInto(hash, cipherKey, filled);
                    }
                }
#pragma warning restore CA1850 // Prefer static HashData method

                return cipherKey;
            }

            // The hash of a part of 'input' in 'destination', with no other array left with it.
            private static void HashInto(MD5 md5, byte[] input, int offset, int count, byte[] destination)
            {
#if NET
                var isHashed = md5.TryComputeHash(input.AsSpan(offset, count), destination, out _);
                System.Diagnostics.Debug.Assert(isHashed, "The destination is too short for the hash.");
#else
                var computed = md5.ComputeHash(input, offset, count);
                Buffer.BlockCopy(computed, 0, destination, 0, computed.Length);
                SensitiveArrays.Clear("kdf", computed);
#endif
            }

            // As much of 'source' as fits in 'destination' from 'offset'; returns how much was copied.
            private static int CopyInto(byte[] source, byte[] destination, int offset)
            {
                var count = Math.Min(source.Length, destination.Length - offset);
                Buffer.BlockCopy(source, 0, destination, offset, count);
                return count;
            }
        }
    }
}
