using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// An encrypted key file read without a pass phrase fails with <see cref="SshPassPhraseNullOrEmptyException"/> in every
    /// format, PKCS#8 too: whoever reads it can then tell that it needs one from any other failure, without looking at
    /// the file again.
    /// </summary>
    [TestClass]
    public class PrivateKeyFileTest_EncryptedWithoutPassPhrase : TestBase
    {
        [TestMethod]
        [DataRow("Key.OPENSSH.ED25519.PKCS8.Encrypted.Aes.256.CBC.12345.txt", null)]
        [DataRow("Key.OPENSSH.ED25519.PKCS8.Encrypted.Aes.256.CBC.12345.txt", "")]
        [DataRow("Key.ECDSA.PKCS8.Encrypted.Aes.256.CBC.12345.txt", null)]
        [DataRow("Key.RSA.PKCS8.Encrypted.Aes.256.CBC.12345.txt", null)]
        [DataRow("Key.RSA.Encrypted.Aes.128.CBC.12345.txt", null)]
        [DataRow("Key.OPENSSH.ED25519.Encrypted.txt", null)]
        [DataRow("Key.PuTTY3.Ed25519.Encrypted.Argon2id.12345.ppk", null)]
        [DataRow("Key.SSH2.RSA.Encrypted.Des.CBC.12345.txt", null)]
        public void Open_EncryptedWithoutPassPhrase_ThrowsSshPassPhraseNullOrEmptyException(string name, string passPhrase)
        {
            using (var stream = GetData(name))
            {
                var ex = Assert.ThrowsExactly<SshPassPhraseNullOrEmptyException>(() => new PrivateKeyFile(stream, passPhrase));

                Assert.AreEqual("Private key is encrypted but passphrase is empty.", ex.Message);
            }
        }
    }
}
