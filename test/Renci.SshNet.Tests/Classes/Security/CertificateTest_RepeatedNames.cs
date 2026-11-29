using System;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Security;

namespace Renci.SshNet.Tests.Classes.Security
{
    /// <summary>
    /// A certificate whose critical options or extensions repeat a name is not valid (PROTOCOL.certkeys: each one may
    /// only appear once): it fails with an error that says so, not with the <see cref="ArgumentException"/> of a
    /// dictionary ("An item with the same key has already been added").
    /// </summary>
    [TestClass]
    public class CertificateTest_RepeatedNames
    {
        [TestMethod]
        public void Ctor_DistinctNames_LoadsThem()
        {
            var certificate = new Certificate(Ed25519Certificate(Pairs("force-command", "true"), Pairs("ext-a", "", "ext-b", "")));

            Assert.HasCount(1, certificate.CriticalOptions);
            Assert.HasCount(2, certificate.Extensions);
        }

        [TestMethod]
        public void Ctor_RepeatedExtension_ThrowsSshException()
        {
            var ex = Assert.ThrowsExactly<SshException>(() => new Certificate(Ed25519Certificate(Pairs(), Pairs("ext-a", "", "ext-a", ""))));

            Assert.AreEqual("The certificate has more than one extension named 'ext-a'.", ex.Message);
        }

        [TestMethod]
        public void Ctor_RepeatedCriticalOption_ThrowsSshException()
        {
            var ex = Assert.ThrowsExactly<SshException>(() => new Certificate(Ed25519Certificate(Pairs("force-command", "true", "force-command", "false"), Pairs())));

            Assert.AreEqual("The certificate has more than one critical option named 'force-command'.", ex.Message);
        }

        // An ssh-ed25519 host certificate, with the given critical options and extensions; its signature is not checked
        // when it is read.
        private static byte[] Ed25519Certificate(byte[] criticalOptions, byte[] extensions)
        {
            var publicKey = new byte[32];
            for (var i = 0; i < publicKey.Length; i++)
            {
                publicKey[i] = (byte)(i + 1);
            }

            using var stream = new SshDataStream(0);
            stream.Write("ssh-ed25519-cert-v01@openssh.com", Encoding.UTF8);
            stream.WriteBinary(new byte[32]); // nonce
            stream.WriteBinary(publicKey);
            stream.Write(1UL); // serial
            stream.Write(2U); // type: host
            stream.Write("key-id", Encoding.UTF8);
            stream.WriteBinary([]); // valid principals
            stream.Write(0UL); // valid after
            stream.Write(ulong.MaxValue); // valid before
            stream.WriteBinary(criticalOptions);
            stream.WriteBinary(extensions);
            stream.WriteBinary([]); // reserved
            stream.WriteBinary([1]); // signature key
            stream.WriteBinary([1]); // signature
            return stream.ToArray();
        }

        private static byte[] Pairs(params string[] namesAndData)
        {
            using var stream = new SshDataStream(0);
            foreach (var value in namesAndData)
            {
                stream.Write(value, Encoding.UTF8);
            }

            return stream.ToArray();
        }
    }
}
