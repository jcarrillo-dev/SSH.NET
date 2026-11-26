using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Security;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// What <see cref="PrivateKeyFile"/> holds in the clear while it reads a key (the file, what it decodes and decrypts
    /// to, the passphrase and what is derived from it) is cleared when it returns, and the private part that the key
    /// keeps is a copy of its own that <see cref="PrivateKeyFile.Dispose()"/> clears.
    /// </summary>
    /// <remarks>
    /// The tests watch the arrays that are cleared (<see cref="SensitiveArrays.ClearingForTesting"/>), by what they held
    /// when they were about to be cleared, check that each one that a format goes through was cleared with what it should
    /// hold, and check the arrays themselves afterwards: they are told of an array before it is cleared, so what they
    /// copied then does not show that it was. The copies that the framework and BouncyCastle make inside their own
    /// objects are out of reach and not checked here.
    /// </remarks>
    [TestClass]
    public class PrivateKeyFileTest_ClearsKeyMaterial : TestBase
    {
        private readonly List<(string Name, byte[] Array, byte[] Content)> _cleared = [];
        private readonly List<(string Name, char[] Array, char[] Content)> _clearedChars = [];

        /// <summary>
        /// Gets the private key files of the tests, with their passphrase.
        /// </summary>
        public static IEnumerable<object[]> KeyFiles
        {
            get
            {
                return
                [
                    ["Key.ECDSA.Encrypted.txt", "12345"],
                    ["Key.ECDSA.PKCS8.Encrypted.Aes.256.CBC.12345.txt", "12345"],
                    ["Key.ECDSA.PKCS8.txt", null],
                    ["Key.ECDSA.txt", null],
                    ["Key.ECDSA384.Encrypted.txt", "12345"],
                    ["Key.ECDSA384.txt", null],
                    ["Key.ECDSA521.Encrypted.txt", "12345"],
                    ["Key.ECDSA521.txt", null],
                    ["Key.OPENSSH.ECDSA.Encrypted.Aes.128.CTR.txt", "12345"],
                    ["Key.OPENSSH.ECDSA.Encrypted.txt", "12345"],
                    ["Key.OPENSSH.ECDSA.txt", null],
                    ["Key.OPENSSH.ECDSA384.Encrypted.Aes.256.GCM.txt", "12345"],
                    ["Key.OPENSSH.ECDSA384.Encrypted.txt", "12345"],
                    ["Key.OPENSSH.ECDSA384.txt", null],
                    ["Key.OPENSSH.ECDSA521.Encrypted.Aes.192.CBC.txt", "12345"],
                    ["Key.OPENSSH.ECDSA521.Encrypted.txt", "12345"],
                    ["Key.OPENSSH.ECDSA521.txt", null],
                    ["Key.OPENSSH.ED25519.Encrypted.3Des.CBC.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.Aes.128.CBC.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.Aes.128.GCM.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.Aes.256.CBC.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.Aes.256.CTR.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.ChaCha20.Poly1305.txt", "12345"],
                    ["Key.OPENSSH.ED25519.Encrypted.txt", "12345"],
                    ["Key.OPENSSH.ED25519.PKCS8.Encrypted.Aes.256.CBC.12345.txt", "12345"],
                    ["Key.OPENSSH.ED25519.PKCS8.txt", null],
                    ["Key.OPENSSH.ED25519.txt", null],
                    ["Key.OPENSSH.RSA.Encrypted.Aes.192.CTR.txt", "12345"],
                    ["Key.OPENSSH.RSA.Encrypted.txt", "12345"],
                    ["Key.OPENSSH.RSA.txt", null],
                    ["Key.PuTTY2.Ed25519.Encrypted.12345.ppk", "12345"],
                    ["Key.PuTTY2.Ed25519.ppk", null],
                    ["Key.PuTTY2.RSA.Encrypted.12345.ppk", "12345"],
                    ["Key.PuTTY2.RSA.ppk", null],
                    ["Key.PuTTY3.ECDSA.Encrypted.Argon2id.12345.ppk", "12345"],
                    ["Key.PuTTY3.ECDSA.LeadingZero.ppk", null],
                    ["Key.PuTTY3.ECDSA.ppk", null],
                    ["Key.PuTTY3.Ed25519.Encrypted.Argon2i.12345.ppk", "12345"],
                    ["Key.PuTTY3.Ed25519.Encrypted.Argon2d.12345.ppk", "12345"],
                    ["Key.PuTTY3.Ed25519.Encrypted.Argon2id.12345.ppk", "12345"],
                    ["Key.PuTTY3.Ed25519.ppk", null],
                    ["Key.PuTTY3.RSA.Encrypted.Argon2id.12345.ppk", "12345"],
                    ["Key.PuTTY3.RSA.ppk", null],
                    ["Key.RSA.Encrypted.Aes.128.CBC.12345.txt", "12345"],
                    ["Key.RSA.Encrypted.Aes.192.CBC.12345.txt", "12345"],
                    ["Key.RSA.Encrypted.Aes.256.CBC.12345.txt", "12345"],
                    ["Key.RSA.Encrypted.Des.Ede3.CBC.12345.txt", "12345"],
                    ["Key.RSA.Encrypted.Des.Ede3.CFB.1234567890.txt", "1234567890"],
                    ["Key.RSA.PKCS8.Encrypted.Aes.256.CBC.12345.txt", "12345"],
                    ["Key.RSA.PKCS8.txt", null],
                    ["Key.RSA.txt", null],
                    ["Key.SSH2.RSA.Encrypted.Des.CBC.12345.txt", "12345"],
                    ["Key.SSH2.RSA.txt", null],
                ];
            }
        }

        [TestInitialize]
        public void Watch()
        {
            SensitiveArrays.ClearingForTesting = (name, array) => _cleared.Add((name, array, array.ToArray()));
            SensitiveArrays.ClearingCharsForTesting = (name, array) => _clearedChars.Add((name, array, array.ToArray()));
        }

        [TestCleanup]
        public void StopWatching()
        {
            SensitiveArrays.ClearingForTesting = null;
            SensitiveArrays.ClearingCharsForTesting = null;
        }

        [TestMethod]
        [DynamicData(nameof(KeyFiles))]
        public void Open_ClearsWhatTheKeyWasReadWith(string name, string passPhrase)
        {
            var file = ReadAll(name);

            using (var stream = new MemoryStream(file))
            using (var keyFile = new PrivateKeyFile(stream, passPhrase))
            {
                var privatePart = PrivatePart(keyFile.Key);

                foreach (var expected in ExpectedNames(Encoding.ASCII.GetString(file), keyFile.Key, passPhrase))
                {
                    Assert.IsTrue(_cleared.Exists(c => c.Name == expected), $"No array with '{expected}' was cleared.");
                }

                Assert.IsTrue(
                    _cleared.Exists(c => c.Name == "file" && c.Content.AsSpan().StartsWith(file)),
                    "The array with the bytes of the file was not cleared.");
                Assert.IsTrue(
                    _cleared.Exists(c => c.Name != "file" && c.Content.AsSpan().IndexOf(privatePart) >= 0),
                    "No array that held the private part of the key was cleared.");

                if (passPhrase is not null)
                {
                    var expectedPassPhrase = Encoding.UTF8.GetBytes(passPhrase);

                    Assert.IsTrue(
                        _cleared.Exists(c => c.Name == "passphrase" && c.Content.AsSpan().SequenceEqual(expectedPassPhrase)),
                        "The array with the passphrase was not cleared.");
                }

                if (IsPkcs8(Encoding.ASCII.GetString(file)) && passPhrase is not null)
                {
                    Assert.IsTrue(
                        _clearedChars.Exists(c => c.Name == "passphrase" && new string(c.Content) == passPhrase),
                        "The characters of the passphrase that BouncyCastle was given were not cleared.");
                }

                AssertWatchedArraysAreZero("once the key is read");
            }

            AssertWatchedArraysAreZero("once the key file is disposed");
        }

        [TestMethod]
        public void Open_FromAFile_ClearsTheBytesOfTheFile()
        {
            var file = ReadAll("Key.OPENSSH.ED25519.txt");
            var path = Path.GetTempFileName();

            try
            {
                File.WriteAllBytes(path, file);

                using (var keyFile = new PrivateKeyFile(path))
                {
                    Assert.IsInstanceOfType<ED25519Key>(keyFile.Key);
                }
            }
            finally
            {
                File.Delete(path);
            }

            Assert.IsTrue(
                _cleared.Exists(c => c.Name == "file" && c.Content.AsSpan().StartsWith(file)),
                "The array with the bytes of the file was not cleared.");
            AssertWatchedArraysAreZero("once the key file is disposed");
        }

        [TestMethod]
        [DataRow("Key.OPENSSH.ED25519.txt", null)]
        [DataRow("Key.OPENSSH.ED25519.Encrypted.Aes.256.CTR.txt", "12345")]
        [DataRow("Key.PuTTY3.Ed25519.ppk", null)]
        [DataRow("Key.OPENSSH.ED25519.PKCS8.txt", null)]
        [DataRow("Key.OPENSSH.ECDSA.txt", null)]
        [DataRow("Key.OPENSSH.ECDSA521.Encrypted.txt", "12345")]
        [DataRow("Key.ECDSA.txt", null)]
        [DataRow("Key.ECDSA.PKCS8.txt", null)]
        [DataRow("Key.PuTTY3.ECDSA.LeadingZero.ppk", null)]
        public void Dispose_ClearsThePrivatePartThatTheKeyKept(string name, string passPhrase)
        {
            PrivateKeyFile keyFile;

            using (var stream = GetData(name))
            {
                keyFile = new PrivateKeyFile(stream, passPhrase);
            }

            var privatePart = keyFile.Key is ED25519Key ed25519 ? ed25519.PrivateKey : ((EcdsaKey)keyFile.Key).PrivateKey;

            Assert.AreNotEqual(-1, privatePart.AsSpan().IndexOfAnyExcept((byte)0), "The key does not hold its private part.");
            Assert.IsFalse(_cleared.Exists(c => ReferenceEquals(c.Array, privatePart)), "The key kept an array that the reader cleared.");

            keyFile.Dispose();

            Assert.AreEqual(-1, privatePart.AsSpan().IndexOfAnyExcept((byte)0), "Dispose did not clear the private part of the key.");
        }

#if NET
        [TestMethod]
        [DataRow("Key.OPENSSH.ED25519.txt", null)]
        [DataRow("Key.OPENSSH.ED25519.Encrypted.ChaCha20.Poly1305.txt", "12345")]
        [DataRow("Key.OPENSSH.ED25519.PKCS8.Encrypted.Aes.256.CBC.12345.txt", "12345")]
        [DataRow("Key.PuTTY2.Ed25519.Encrypted.12345.ppk", "12345")]
        [DataRow("Key.OPENSSH.ECDSA.txt", null)]
        [DataRow("Key.OPENSSH.ECDSA.Encrypted.Aes.128.CTR.txt", "12345")]
        [DataRow("Key.ECDSA.txt", null)]
        [DataRow("Key.ECDSA.Encrypted.txt", "12345")]
        [DataRow("Key.ECDSA.PKCS8.Encrypted.Aes.256.CBC.12345.txt", "12345")]
        [DataRow("Key.PuTTY3.ECDSA.Encrypted.Argon2id.12345.ppk", "12345")]
        public void ThePrivatePartThatTheKeyKeeps_IsPinned(string name, string passPhrase)
        {
            using (PinnedArrayAssert.NoCollections())
            {
                var witness = PinnedArrayAssert.CreateWitness();

                using (var stream = GetData(name))
                using (var keyFile = new PrivateKeyFile(stream, passPhrase))
                {
                    var privatePart = keyFile.Key is ED25519Key ed25519 ? ed25519.PrivateKey : ((EcdsaKey)keyFile.Key).PrivateKey;

                    PinnedArrayAssert.IsPinned(privatePart, witness, "The private part of the key is not pinned.");
                }
            }
        }

        [TestMethod]
        public void TheArraysThatTheReaderCreates_ArePinned()
        {
            var witness = PinnedArrayAssert.CreateWitness();
            var created = new List<byte[]>();
            var names = new HashSet<string>(StringComparer.Ordinal) { "file", "data", "passphrase", "kdf", "cipher key", "cipher iv" };
            SensitiveArrays.ClearingForTesting = (name, array) =>
            {
                if (names.Contains(name))
                {
                    created.Add(array);
                }
            };

            using (var stream = GetData("Key.OPENSSH.ED25519.Encrypted.Aes.256.CTR.txt"))
            using (var keyFile = new PrivateKeyFile(stream, "12345"))
            {
                Assert.IsInstanceOfType<ED25519Key>(keyFile.Key);
            }

            Assert.IsGreaterThanOrEqualTo(6, created.Count);

            foreach (var array in created)
            {
                PinnedArrayAssert.IsPinned(array, witness, "An array that the reader created is not pinned.");
            }
        }

        // Every array that the reading goes through is pinned, whoever created it, except the ones that other code
        // creates with the key material in them (BornElsewhere), which are cleared without being pinned: an ordinary
        // array may be moved by the garbage collector before it is cleared, and the copy left behind is out of reach.
        [TestMethod]
        [DynamicData(nameof(KeyFiles))]
        public void Open_EveryArrayWithKeyMaterial_IsPinned(string name, string passPhrase)
        {
            var file = ReadAll(name);
            var bornElsewhere = BornElsewhere(Encoding.ASCII.GetString(file));

            using (PinnedArrayAssert.NoCollections())
            {
                var witness = PinnedArrayAssert.CreateWitness();

                using (var stream = new MemoryStream(file))
                using (var keyFile = new PrivateKeyFile(stream, passPhrase))
                {
                    Assert.IsNotNull(keyFile.Key);
                }

                // All of them at once, to see every array of the format that is not pinned.
                var notPinned = _cleared.Where(c => !bornElsewhere.Contains(c.Name) && !PinnedArrayAssert.IsPinnedArray(c.Array, witness)).Select(c => $"{c.Name} ({c.Array.Length} B)")
                    .Concat(_clearedChars.Where(c => !PinnedArrayAssert.IsPinnedArray(c.Array, witness)).Select(c => $"{c.Name} ({c.Array.Length} characters)"))
                    .ToList();

                Assert.IsEmpty(notPinned, $"Arrays with key material that are not pinned: {string.Join(", ", notPinned)}.");

                // The exceptions are exact: each one is there, and not pinned (else it is no longer an exception).
                foreach (var arrayName in bornElsewhere)
                {
                    var arrays = _cleared.Where(c => c.Name == arrayName).ToList();

                    Assert.IsNotEmpty(arrays, $"No array with '{arrayName}', which other code creates, was cleared.");

                    foreach (var (_, array, _) in arrays)
                    {
                        PinnedArrayAssert.IsNotPinned(array, witness, $"The array with '{arrayName}' is pinned: it is no longer created by other code.");
                    }
                }
            }
        }

        // The arrays with key material that are created by other code and are only cleared: the private key of a PKCS#8
        // file, which BouncyCastle decodes (and decrypts) into an array of its own.
        private static HashSet<string> BornElsewhere(string file)
        {
            return IsPkcs8(file) ? new HashSet<string>(StringComparer.Ordinal) { "private" } : new HashSet<string>(StringComparer.Ordinal);
        }
#endif

        // What was cleared is still clear: an array is told to the tests before it is cleared.
        private void AssertWatchedArraysAreZero(string when)
        {
            foreach (var (name, array, _) in _cleared)
            {
                Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept((byte)0), $"The array with '{name}' is not zero {when}.");
            }

            foreach (var (name, array, _) in _clearedChars)
            {
                Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept('\0'), $"The array of characters with '{name}' is not zero {when}.");
            }
        }

        // The names of the arrays that each format goes through (see the readers of PrivateKeyFile).
        private static List<string> ExpectedNames(string file, Key key, string passPhrase)
        {
            var isEncrypted = passPhrase is not null;
            var names = new List<string> { "file", "data" };

            if (isEncrypted)
            {
                names.Add("passphrase");
            }

            if (key is RsaKey)
            {
                names.Add("rsa parameters");
            }

            if (file.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", StringComparison.Ordinal))
            {
                names.Add("private section");

                if (key is not RsaKey)
                {
                    names.Add("private");
                }

                if (isEncrypted)
                {
                    names.AddRange(["kdf", "cipher key", "cipher iv", "bcrypt"]);
                }
            }
            else if (file.StartsWith("-----BEGIN RSA PRIVATE KEY-----", StringComparison.Ordinal) || file.StartsWith("-----BEGIN EC PRIVATE KEY-----", StringComparison.Ordinal))
            {
                if (key is EcdsaKey)
                {
                    names.Add("private scalar");
                }

                if (isEncrypted)
                {
                    names.AddRange(["kdf input", "kdf", "cipher key", "private section"]);
                }
            }
            else if (IsPkcs8(file))
            {
                names.Add("private");

                if (key is EcdsaKey)
                {
                    names.Add("private scalar");
                }
            }
            else if (file.StartsWith("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----", StringComparison.Ordinal))
            {
                names.AddRange(["private section", "private"]);

                if (isEncrypted)
                {
                    names.AddRange(["kdf input", "kdf", "cipher key"]);
                }
            }
            else
            {
                Assert.IsTrue(file.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal));
                names.Add("mac data");

                if (key is not RsaKey)
                {
                    names.Add("private");
                }

                if (isEncrypted)
                {
                    names.AddRange(["kdf", "cipher key", "mac key", "private section"]);

                    if (file.StartsWith("PuTTY-User-Key-File-3", StringComparison.Ordinal))
                    {
                        names.Add("cipher iv");
                    }
                    else
                    {
                        // The pass phrase after the number of each hash of the key derivation, and before it the start
                        // of the input of the MAC key.
                        names.AddRange(["kdf input", "mac key input"]);
#if !NET
                        names.Add("kdf hash");
#endif
                    }
                }
            }

            return names;
        }

        private static bool IsPkcs8(string file)
        {
            return file.StartsWith("-----BEGIN PRIVATE KEY-----", StringComparison.Ordinal) || file.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal);
        }

        // The secret that the key is made of: the Ed25519 seed, the ECDSA scalar or the RSA private exponent, without
        // leading zeros, as it appears in whatever holds it.
        private static byte[] PrivatePart(Key key)
        {
            return key switch
            {
                ED25519Key ed25519 => ed25519.PrivateKey.ToArray(),
                EcdsaKey ecdsa => ecdsa.PrivateKey.TrimLeadingZeros().ToArray(),
                RsaKey rsa => rsa.D.ToByteArray(isUnsigned: true, isBigEndian: true),
                _ => throw new AssertFailedException($"Unexpected key {key.GetType()}."),
            };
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
