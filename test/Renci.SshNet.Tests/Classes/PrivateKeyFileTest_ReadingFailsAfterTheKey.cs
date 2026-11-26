using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
#if NET
using Renci.SshNet.Security;
#endif
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A key keeps a copy of its private part that only its Dispose clears. When reading a key file fails after the key was
    /// built (the end of the file is damaged, or the certificate cannot be read), nobody else can dispose the key: the reader
    /// does, and the copy is cleared.
    /// </summary>
    [TestClass]
    public class PrivateKeyFileTest_ReadingFailsAfterTheKey : TestBase
    {
        private readonly List<(string Name, byte[] Array)> _cleared = [];

        [TestInitialize]
        public void Watch()
        {
            SensitiveArrays.ClearingForTesting = (name, array) => _cleared.Add((name, array));
        }

        [TestCleanup]
        public void StopWatching()
        {
            SensitiveArrays.ClearingForTesting = null;
        }

        [TestMethod]
        public void Open_OpenSshFileWithWrongPadding_ClearsThePrivatePartOfTheKey()
        {
            var file = WithWrongPadding(ReadText("Key.OPENSSH.ED25519.txt"));

            using (var stream = new MemoryStream(Encoding.ASCII.GetBytes(file)))
            {
                var exception = Assert.ThrowsExactly<SshException>(() => new PrivateKeyFile(stream));

                StringAssert.StartsWith(exception.Message, "Padding of openssh key format contained wrong byte", StringComparison.Ordinal);
            }

            AssertThePrivatePartWasCleared();
        }

        [TestMethod]
        public void Open_CertificateThatIsNotOne_ClearsThePrivatePartOfTheKey()
        {
            using (var key = GetData("Key.OPENSSH.ED25519.txt"))
            using (var certificate = new MemoryStream(Encoding.ASCII.GetBytes("not a certificate")))
            {
                var exception = Assert.ThrowsExactly<SshException>(() => new PrivateKeyFile(key, passPhrase: null, certificate));

                Assert.AreEqual("Invalid certificate file.", exception.Message);
            }

            AssertThePrivatePartWasCleared();
        }

#if NET
        [TestMethod]
        public void EcdsaKey_ThatTheFrameworkRejects_ClearsItsCopyOfThePrivateKey()
        {
            // A point that is not on the curve.
            var publicKey = new byte[65];
            publicKey[0] = 4;
            var privateKey = Enumerable.Repeat((byte)7, 32).ToArray();

            _ = Assert.Throws<System.Security.Cryptography.CryptographicException>(() => new EcdsaKey("nistp256", publicKey, privateKey));

            AssertThePrivatePartWasCleared();
        }
#endif

        // The key disposed itself, and its copy of the private part is zero.
        private void AssertThePrivatePartWasCleared()
        {
            var copies = _cleared.Where(c => c.Name == "private key").ToList();

            Assert.HasCount(1, copies, "The key that was built was not disposed.");
            Assert.AreEqual(-1, copies[0].Array.AsSpan().IndexOfAnyExcept((byte)0), "The copy of the private part of the key is not zero.");
        }

        // The same key with eight more bytes of padding at the end of its private section, the last of them wrong: the
        // key itself is read, and the reading fails afterwards.
        private static string WithWrongPadding(string file)
        {
            var lines = file.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
            var blob = Convert.FromBase64String(string.Concat(lines.Skip(1).Take(lines.Count - 2)));

            // The private section is the last string of the file, unencrypted: magic, cipher, kdf, kdf options, number of
            // keys, public key, private section.
            var position = "openssh-key-v1\0"u8.Length;

            for (var i = 0; i < 3; i++)
            {
                position += 4 + (int)BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(position));
            }

            position += 4;
            position += 4 + (int)BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(position));
            var sectionLength = (int)BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(position));
            var section = blob.AsSpan(position + 4, sectionLength);

            // In the section: two check numbers, the type, the public key, the private key and the comment; the rest is
            // the padding, 1, 2, 3...
            var offset = 8;

            for (var i = 0; i < 4; i++)
            {
                offset += 4 + (int)BinaryPrimitives.ReadUInt32BigEndian(section.Slice(offset));
            }

            var padding = sectionLength - offset;
            var extra = Enumerable.Range(padding + 1, 8).Select(b => (byte)b).ToArray();
            extra[7] = 0xff;

            var tampered = new byte[blob.Length + extra.Length];
            blob.CopyTo(tampered, 0);
            extra.CopyTo(tampered, blob.Length);
            BinaryPrimitives.WriteUInt32BigEndian(tampered.AsSpan(position), (uint)(sectionLength + extra.Length));

            return lines[0] + "\n" + Convert.ToBase64String(tampered, Base64FormattingOptions.InsertLineBreaks) + "\n" + lines[lines.Count - 1] + "\n";
        }

        private static string ReadText(string name)
        {
            using (var stream = GetData(name))
            using (var reader = new StreamReader(stream))
            {
                return reader.ReadToEnd();
            }
        }
    }
}
