using System;
using System.Net;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Common;
using Renci.SshNet.Connection;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Security;

namespace Renci.SshNet.Tests.Classes.Security
{
    /// <summary>
    /// The failures of the host key phase of the key exchange have a type of their own, so that a caller can tell them
    /// from other connection errors without looking at the message, and keep the message and the disconnect reason they
    /// had (callers that recognise the message still do).
    /// </summary>
    [TestClass]
    public class KeyExchangeTest_HostKeyPhase
    {
        private Session _session;

        [TestInitialize]
        public void Setup()
        {
            var connectionInfo = new ConnectionInfo(IPAddress.Loopback.ToString(), 8122, "user", new NoneAuthenticationMethod("user"))
            {
                Timeout = TimeSpan.FromSeconds(5)
            };
            _session = new Session(connectionInfo, new Mock<IServiceFactory>().Object, new Mock<ISocketFactory>().Object);
        }

        [TestCleanup]
        public void Cleanup()
        {
            _session.Dispose();
        }

        [TestMethod]
        public void Start_NoHostKeyAlgorithmInCommon_ThrowsSshNoMatchingHostKeyAlgorithmException()
        {
            using var keyExchange = new KeyExchangeStub(isExchangeHashValid: true);
            var message = new KeyExchangeInitMessage { ServerHostKeyAlgorithms = ["no-such-host-key-algorithm"] };

            var ex = Assert.ThrowsExactly<SshNoMatchingHostKeyAlgorithmException>(() => keyExchange.Start(_session, message, sendClientInitMessage: false));

            Assert.IsInstanceOfType<SshHostKeyException>(ex);
            Assert.AreEqual("No matching host key algorithm (server offers no-such-host-key-algorithm)", ex.Message);
            Assert.AreEqual(DisconnectReason.KeyExchangeFailed, ex.DisconnectReason);
        }

        [TestMethod]
        public void Finish_HostKeyNotVerified_ThrowsSshHostKeyNotVerifiedException()
        {
            using var keyExchange = new KeyExchangeStub(isExchangeHashValid: false);

            var ex = Assert.ThrowsExactly<SshHostKeyNotVerifiedException>(keyExchange.Finish);

            Assert.IsInstanceOfType<SshHostKeyException>(ex);
            Assert.AreEqual("Host key could not be verified.", ex.Message);
            Assert.AreEqual(DisconnectReason.KeyExchangeFailed, ex.DisconnectReason);
        }

        // A key exchange whose exchange hash is valid or not, as the test needs: the real ones verify the signature of the
        // host key and ask HostKeyReceived whether to trust it, and either failing makes ValidateExchangeHash false.
        private sealed class KeyExchangeStub(bool isExchangeHashValid) : KeyExchange
        {
            public override string Name
            {
                get { return "test-key-exchange"; }
            }

            protected override bool ValidateExchangeHash()
            {
                return isExchangeHashValid;
            }

            protected override byte[] CalculateHash()
            {
                return new byte[32];
            }

            protected override byte[] Hash(byte[] hashData)
            {
                return hashData;
            }
        }
    }
}
