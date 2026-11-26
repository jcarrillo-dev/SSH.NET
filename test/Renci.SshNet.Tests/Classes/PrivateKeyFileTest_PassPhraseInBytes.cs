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
    /// <see cref="PrivateKeyFile.FromFile(string, ReadOnlySpan{byte})"/> and
    /// <see cref="PrivateKeyFile.FromStream(Stream, ReadOnlySpan{byte})"/>, with the pass phrase in UTF-8, so that it does not need to become a string: the key is
    /// the one that the pass phrase as a string opens, the copy that is made of it is cleared, and the bytes of the caller
    /// are left as they were.
    /// </summary>
    [TestClass]
    public class PrivateKeyFileTest_PassPhraseInBytes : TestBase
    {
        private const string Name = "Key.OPENSSH.ED25519.Encrypted.Aes.256.CTR.txt";

        private readonly List<(string Name, byte[] Array, byte[] Content)> _cleared = [];

        [TestInitialize]
        public void Watch()
        {
            SensitiveArrays.ClearingForTesting = (name, array) => _cleared.Add((name, array, array.ToArray()));
        }

        [TestCleanup]
        public void StopWatching()
        {
            SensitiveArrays.ClearingForTesting = null;
        }

        [TestMethod]
        public void FromAStream_ReadsTheKeyAndClearsTheCopyOfThePassPhrase()
        {
            var passPhrase = Encoding.UTF8.GetBytes("12345");
            byte[] privateKey;

            using (var stream = GetData(Name))
            using (var keyFile = PrivateKeyFile.FromStream(stream, passPhrase))
            {
                privateKey = ((ED25519Key)keyFile.Key).PrivateKey.ToArray();
            }

            AssertCopyCleared(passPhrase);
            AssertSameKey(privateKey);
        }

        [TestMethod]
        public void FromAFile_ReadsTheKeyAndClearsTheCopyOfThePassPhrase()
        {
            var passPhrase = Encoding.UTF8.GetBytes("12345");
            var path = Path.GetTempFileName();
            byte[] privateKey;

            try
            {
                using (var stream = GetData(Name))
                using (var file = File.Create(path))
                {
                    stream.CopyTo(file);
                }

                using (var keyFile = PrivateKeyFile.FromFile(path, passPhrase))
                {
                    privateKey = ((ED25519Key)keyFile.Key).PrivateKey.ToArray();
                }
            }
            finally
            {
                File.Delete(path);
            }

            AssertCopyCleared(passPhrase);
            AssertSameKey(privateKey);
        }

        [TestMethod]
        public void Empty_IsNoPassPhrase()
        {
            using (var stream = GetData(Name))
            {
                _ = Assert.ThrowsExactly<SshPassPhraseNullOrEmptyException>(() => PrivateKeyFile.FromStream(stream, ReadOnlySpan<byte>.Empty));
            }
        }

        // The key that the pass phrase as a string opens (after the checks of what was cleared: it clears a copy too).
        private static void AssertSameKey(byte[] privateKey)
        {
            using (var reference = new PrivateKeyFile(GetData(Name), "12345"))
            {
                CollectionAssert.AreEqual(((ED25519Key)reference.Key).PrivateKey, privateKey);
            }
        }

        private void AssertCopyCleared(byte[] passPhrase)
        {
            CollectionAssert.AreEqual(Encoding.UTF8.GetBytes("12345"), passPhrase, "The bytes given by the caller are the caller's: they are not cleared.");
            Assert.IsTrue(
                _cleared.Exists(c => c.Name == "passphrase" && c.Content.AsSpan().SequenceEqual(passPhrase)),
                "The copy of the passphrase was not cleared.");

            // The tests are told of an array before it is cleared: the arrays themselves are checked afterwards.
            foreach (var (name, array, _) in _cleared)
            {
                Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept((byte)0), $"The array with '{name}' is not zero.");
            }
        }
    }
}
