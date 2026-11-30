using System;
using System.Collections.Generic;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Security;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes.Security
{
    /// <summary>
    /// The certificate of a host key is only verified when PROTOCOL.certkeys allows it: a host certificate (not a user
    /// one), without critical options (none is defined for host certificates, and an unrecognised one must make it be
    /// refused), within "valid after &lt;= current time &lt; valid before", and signed by a CA key that is not a
    /// certificate itself ("chained" certificates are not supported).
    /// </summary>
    [TestClass]
    public class CertificateHostAlgorithmTest_HostCertificateRules : TestBase
    {
        private const string CertificateName = "ssh-ed25519-cert-v01@openssh.com";
        private const string CaCertificateName = "ecdsa-sha2-nistp256-cert-v01@openssh.com";
        private const uint UserCertificate = 1;
        private const uint HostCertificate = 2;

        private static readonly byte[] ExchangeHash = Encoding.UTF8.GetBytes("the exchange hash of the session");

        private PrivateKeyFile _hostKeyFile;
        private PrivateKeyFile _caKeyFile;
        private PrivateKeyFile _rootKeyFile;

        protected override void OnInit()
        {
            base.OnInit();

            _hostKeyFile = new PrivateKeyFile(GetData("Key.OPENSSH.ED25519.txt"));
            _caKeyFile = new PrivateKeyFile(GetData("Key.OPENSSH.ECDSA.txt"));
            _rootKeyFile = new PrivateKeyFile(GetData("Key.ECDSA.txt"));
        }

        protected override void OnCleanup()
        {
            _hostKeyFile?.Dispose();
            _caKeyFile?.Dispose();
            _rootKeyFile?.Dispose();

            base.OnCleanup();
        }

        [TestMethod]
        public void HostCertificate_IsVerified()
        {
            Assert.IsTrue(Verify(Build()), "A valid host certificate was not verified: the certificates of these tests are not built right.");
        }

        [TestMethod]
        public void UserCertificate_IsNotVerified()
        {
            Assert.IsFalse(Verify(Build(type: UserCertificate)), "A user certificate was taken for the certificate of a host.");
        }

        [TestMethod]
        [DataRow("force-command")]
        [DataRow("x-unknown-option@example.com")]
        public void CriticalOption_IsNotVerified(string name)
        {
            Assert.IsFalse(Verify(Build(criticalOptions: Pairs(name, string.Empty))), "A host certificate with a critical option was verified.");
        }

        [TestMethod]
        public void ValidAfterIsNow_IsVerified()
        {
            Assert.IsTrue(VerifyWithinTheSameSecond(now => Build(validAfter: now)), "The first second of the certificate was not valid.");
        }

        [TestMethod]
        public void ValidBeforeIsNow_IsNotVerified()
        {
            Assert.IsFalse(VerifyWithinTheSameSecond(now => Build(validBefore: now)), "The certificate was valid at its \"valid before\" time.");
        }

        [TestMethod]
        public void CertificateAuthorityKeyIsACertificate_SignedWithItsKey_IsNotVerified()
        {
            var certificate = Build(signatureKey: CaCertificate(), sign: SignWithCaKey);

            Assert.IsFalse(Verify(certificate), "A certificate signed by the key of another certificate was verified.");
        }

        [TestMethod]
        public void CertificateAuthorityKeyIsACertificate_SignedAsTheCertificate_IsNotVerified()
        {
            // The signature names the certificate type of the CA key: the CA key would then be read, and verified, as the
            // certificate of a host.
            var certificate = Build(
                signatureKey: CaCertificate(),
                sign: bytes => new KeyHostAlgorithm.SignatureKeyData(CaCertificateName, _caKeyFile.Key.Sign(bytes)).GetBytes());

            Assert.IsFalse(Verify(certificate), "A chained certificate was verified.");
        }

        [TestMethod]
        public void CertificateAuthorityKeyHasACertificateType_IsNotVerified()
        {
            // The public key of the CA, with the name of a certificate type.
            var signatureKey = new SshKeyData(CaCertificateName, _caKeyFile.Key.Public).GetBytes();

            Assert.IsFalse(Verify(Build(signatureKey: signatureKey, sign: SignWithCaKey)), "A CA key of a certificate type was verified.");
        }

        private bool Verify(byte[] certificate)
        {
            var algorithm = new CertificateHostAlgorithm(CertificateName, new Certificate(certificate), DefaultKeyAlgs);
            var signature = new KeyHostAlgorithm("ssh-ed25519", _hostKeyFile.Key).Sign(ExchangeHash);
            return algorithm.VerifySignature(ExchangeHash, signature);
        }

        // Verifies the certificate built for the current second, again if the second changed meanwhile: what is checked
        // is the first or the last second of the validity period.
        private bool VerifyWithinTheSameSecond(Func<ulong, byte[]> build)
        {
            for (var attempt = 0; attempt < 5; attempt++)
            {
                var now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var isVerified = Verify(build(now));
                if ((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() == now)
                {
                    return isVerified;
                }
            }

            throw new AssertInconclusiveException("The second changed while the certificate was verified, in every attempt.");
        }

        // An ssh-ed25519 certificate of the host key, signed by the CA key unless told otherwise.
        private byte[] Build(
            uint type = HostCertificate,
            byte[] criticalOptions = null,
            ulong validAfter = 0,
            ulong validBefore = ulong.MaxValue,
            byte[] signatureKey = null,
            Func<byte[], byte[]> sign = null)
        {
            return Certificate(
                CertificateName,
                PublicFields(new KeyHostAlgorithm("ssh-ed25519", _hostKeyFile.Key).Data),
                type,
                criticalOptions ?? [],
                validAfter,
                validBefore,
                signatureKey ?? new KeyHostAlgorithm("ecdsa-sha2-nistp256", _caKeyFile.Key).Data,
                sign ?? SignWithCaKey);
        }

        // A certificate of the CA key, signed by the root key: as the CA key of another certificate, a chained one.
        private byte[] CaCertificate()
        {
            return Certificate(
                CaCertificateName,
                PublicFields(new KeyHostAlgorithm("ecdsa-sha2-nistp256", _caKeyFile.Key).Data),
                HostCertificate,
                [],
                0,
                ulong.MaxValue,
                new KeyHostAlgorithm("ecdsa-sha2-nistp256", _rootKeyFile.Key).Data,
                bytes => new KeyHostAlgorithm("ecdsa-sha2-nistp256", _rootKeyFile.Key).Sign(bytes));
        }

        private byte[] SignWithCaKey(byte[] bytes)
        {
            return new KeyHostAlgorithm("ecdsa-sha2-nistp256", _caKeyFile.Key).Sign(bytes);
        }

        // The fields of an OpenSSH certificate (PROTOCOL.certkeys); the signature covers all the fields before it.
        private static byte[] Certificate(
            string name,
            byte[] publicFields,
            uint type,
            byte[] criticalOptions,
            ulong validAfter,
            ulong validBefore,
            byte[] signatureKey,
            Func<byte[], byte[]> sign)
        {
            using var stream = new SshDataStream(0);
            stream.Write(name, Encoding.UTF8);
            stream.WriteBinary(new byte[32]); // nonce
            stream.Write(publicFields);
            stream.Write(1UL); // serial
            stream.Write(type);
            stream.Write("key-id", Encoding.UTF8);
            stream.WriteBinary([]); // valid principals
            stream.Write(validAfter);
            stream.Write(validBefore);
            stream.WriteBinary(criticalOptions);
            stream.WriteBinary([]); // extensions
            stream.WriteBinary([]); // reserved
            stream.WriteBinary(signatureKey);
            var signature = sign(stream.ToArray());
            stream.WriteBinary(signature);
            return stream.ToArray();
        }

        // The public key without the name of its type, as a certificate has it after its nonce.
        private static byte[] PublicFields(byte[] publicKey)
        {
            var nameLength = (publicKey[0] << 24) | (publicKey[1] << 16) | (publicKey[2] << 8) | publicKey[3];
            return publicKey.AsSpan(4 + nameLength).ToArray();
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

        private static IReadOnlyDictionary<string, Func<byte[], KeyHostAlgorithm>> DefaultKeyAlgs
        {
            get
            {
                return new Dictionary<string, Func<byte[], KeyHostAlgorithm>>(new PasswordConnectionInfo("x", "y", "z").HostKeyAlgorithms);
            }
        }
    }
}
