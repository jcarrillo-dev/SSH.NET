#nullable enable
using System;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;

using Renci.SshNet.Common;
using Renci.SshNet.Security;
using Renci.SshNet.Security.Cryptography.Ciphers;

using CipherMode = System.Security.Cryptography.CipherMode;

namespace Renci.SshNet
{
    public partial class PrivateKeyFile
    {
        private sealed class PKCS1 : IPrivateKeyParser
        {
            private readonly string _cipherName;
            private readonly string _salt;
            private readonly string _keyName;
            private readonly byte[] _data;
            private readonly byte[]? _passPhrase;
            private readonly SensitiveArrays _sensitive;

            /// <param name="cipherName">The cipher of the key file, or empty.</param>
            /// <param name="salt">The salt of the key file, or empty.</param>
            /// <param name="keyName">The kind of key.</param>
            /// <param name="data">The decoded key file.</param>
            /// <param name="passPhrase">The pass phrase in UTF-8, or <see langword="null"/>.</param>
            /// <param name="sensitive">Where the arrays with key material are created or added, to be cleared.</param>
            public PKCS1(string cipherName, string salt, string keyName, byte[] data, byte[]? passPhrase, SensitiveArrays sensitive)
            {
                _cipherName = cipherName;
                _salt = salt;
                _keyName = keyName;
                _data = data;
                _passPhrase = passPhrase;
                _sensitive = sensitive;
            }

            public Key Parse()
            {
                byte[] decryptedData;
                if (!string.IsNullOrEmpty(_cipherName) && !string.IsNullOrEmpty(_salt))
                {
                    if (_passPhrase is null || _passPhrase.Length == 0)
                    {
                        throw new SshPassPhraseNullOrEmptyException("Private key is encrypted but passphrase is empty.");
                    }

                    var binarySalt = Convert.FromHexString(_salt);
                    CipherInfo cipher;
                    switch (_cipherName)
                    {
                        case "DES-EDE3-CBC":
                            cipher = new CipherInfo(192, (key, iv) => new TripleDesCipher(key, iv, CipherMode.CBC, pkcs7Padding: true));
                            break;
                        case "DES-EDE3-CFB":
                            cipher = new CipherInfo(192, (key, iv) => new TripleDesCipher(key, iv, CipherMode.CFB, pkcs7Padding: false));
                            break;
                        case "AES-128-CBC":
                            cipher = new CipherInfo(128, (key, iv) => new AesCipher(key, iv, AesCipherMode.CBC, pkcs7Padding: true));
                            break;
                        case "AES-192-CBC":
                            cipher = new CipherInfo(192, (key, iv) => new AesCipher(key, iv, AesCipherMode.CBC, pkcs7Padding: true));
                            break;
                        case "AES-256-CBC":
                            cipher = new CipherInfo(256, (key, iv) => new AesCipher(key, iv, AesCipherMode.CBC, pkcs7Padding: true));
                            break;
                        default:
                            throw new SshException(string.Format(CultureInfo.InvariantCulture, "Private key cipher \"{0}\" is not supported.", _cipherName));
                    }

                    decryptedData = DecryptKey(cipher, _data, _passPhrase, binarySalt, _sensitive);
                }
                else
                {
                    decryptedData = _data;
                }

                switch (_keyName)
                {
                    case "RSA PRIVATE KEY":
                        return new RsaKey(decryptedData);
                    case "EC PRIVATE KEY":
                        return new EcdsaKey(decryptedData);
                    default:
                        throw new NotSupportedException(string.Format(CultureInfo.CurrentCulture, "Key '{0}' is not supported.", _keyName));
                }
            }

            /// <summary>
            /// Decrypts encrypted private key file data.
            /// </summary>
            /// <param name="cipherInfo">The cipher info.</param>
            /// <param name="cipherData">Encrypted data.</param>
            /// <param name="passPhrase">Decryption pass phrase.</param>
            /// <param name="binarySalt">Decryption binary salt.</param>
            /// <param name="sensitive">Where the arrays with key material are created or added, to be cleared.</param>
            /// <returns>Decrypted byte array.</returns>
            /// <exception cref="ArgumentNullException"><paramref name="cipherInfo" />, <paramref name="cipherData" />, <paramref name="passPhrase" /> or <paramref name="binarySalt" /> is <see langword="null"/>.</exception>
            /// <remarks>
            /// The key derivation of OpenSSL (EVP_BytesToKey with MD5 and one round): MD5 of the pass phrase and 8 bytes of
            /// salt, then of the previous hash, the pass phrase and the salt, until there are enough bytes. The input of each
            /// hash and its output go in one array each of <paramref name="sensitive"/>.
            /// </remarks>
            private static byte[] DecryptKey(CipherInfo cipherInfo, byte[] cipherData, byte[] passPhrase, byte[] binarySalt, SensitiveArrays sensitive)
            {
                Debug.Assert(cipherInfo != null);
                Debug.Assert(cipherData != null);
                Debug.Assert(binarySalt != null);

                const int HashLength = 16;
                var keyLength = cipherInfo.KeySize / 8;
                var cipherKey = sensitive.Allocate("cipher key", keyLength);
                var input = sensitive.Allocate("kdf input", HashLength + passPhrase.Length + 8);
                var hash = sensitive.Allocate("kdf", HashLength);
                Buffer.BlockCopy(passPhrase, 0, input, HashLength, passPhrase.Length);
                Buffer.BlockCopy(binarySalt, 0, input, HashLength + passPhrase.Length, 8);

#pragma warning disable CA1850 // Prefer static HashData method; We'll reuse the object on lower targets.
                using (var md5 = MD5.Create())
                {
                    // The first hash is of the pass phrase and the salt; the next ones, of the previous hash too.
                    HashInto(md5, input, HashLength, input.Length - HashLength, hash);
                    var filled = CopyInto(hash, cipherKey, 0);

                    while (filled < keyLength)
                    {
                        Buffer.BlockCopy(hash, 0, input, 0, HashLength);
                        HashInto(md5, input, 0, input.Length, hash);
                        filled += CopyInto(hash, cipherKey, filled);
                    }
                }
#pragma warning restore CA1850 // Prefer static HashData method

                var cipher = cipherInfo.Cipher(cipherKey, binarySalt);

                try
                {
                    // Straight into a pinned array. The padding leaves the plaintext shorter than the ciphertext, and the
                    // DER readers of the key need it to its exact length: what was written then goes to a second pinned
                    // array, and both are cleared.
                    var decrypted = sensitive.Allocate("private section", cipherData.Length);
                    var length = cipher.Decrypt(cipherData, 0, cipherData.Length, decrypted, 0);

                    return length == decrypted.Length ? decrypted : sensitive.Copy("private section", decrypted.AsSpan(0, length));
                }
                finally
                {
                    if (cipher is IDisposable disposable)
                    {
                        disposable.Dispose();
                    }
                }
            }

            // The hash of a part of 'input' in 'destination', with no other array left with it.
            private static void HashInto(MD5 md5, byte[] input, int offset, int count, byte[] destination)
            {
#if NET
                var isHashed = md5.TryComputeHash(input.AsSpan(offset, count), destination, out _);
                Debug.Assert(isHashed, "The destination is too short for the hash.");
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
