using System;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Common;
using Renci.SshNet.Messages.Transport;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A failure that the server or the protocol already decided (the host key, the authentication) is the result of the
    /// connect, also when the token is canceled at the same time: it must not come as an <see cref="OperationCanceledException"/>.
    /// A caller that tells the user why the connect failed (a host key that changed, a password that the server refused)
    /// would otherwise only see a cancellation. What the cancellation itself causes (the socket that it closes) still comes as
    /// a cancellation. The token is canceled once the failure was raised, on the thread that connects
    /// (<see cref="Session.ConnectFailingForTesting"/>, or the authentication that cancels it and then fails).
    /// </summary>
    [TestClass]
    public class SessionTest_ConnectAsync_CanceledAfterADecidedFailure : SessionTest_ConnectingBase
    {
        [TestMethod]
        public async Task ConnectAsync_NoMatchingHostKeyAlgorithmWithTheTokenCanceled_ThrowsTheRejection()
        {
            var rejection = new SshNoMatchingHostKeyAlgorithmException("No matching host key algorithm (server offers rsa-sha2-512)", DisconnectReason.KeyExchangeFailed);

            var exception = await ConnectFailingDuringKeyExchangeAsync<SshNoMatchingHostKeyAlgorithmException>(rejection);

            Assert.AreSame(rejection, exception);
        }

        [TestMethod]
        public async Task ConnectAsync_HostKeyNotVerifiedWithTheTokenCanceled_ThrowsTheRejection()
        {
            var rejection = new SshHostKeyNotVerifiedException("Host key could not be verified.", DisconnectReason.KeyExchangeFailed);

            var exception = await ConnectFailingDuringKeyExchangeAsync<SshHostKeyNotVerifiedException>(rejection);

            Assert.AreSame(rejection, exception);
        }

        [TestMethod]
        public async Task ConnectAsync_AuthenticationRejectedWithTheTokenCanceled_ThrowsTheRejection()
        {
            using var cancellationTokenSource = new CancellationTokenSource();
            var rejection = new SshAuthenticationException("Permission denied (password).");
            _ = ClientAuthenticationMock.Setup(p => p.Authenticate(ConnectionInfo, Session))
                                        .Callback(cancellationTokenSource.Cancel)
                                        .Throws(rejection);

            var exception = await Assert.ThrowsExactlyAsync<SshAuthenticationException>(() => Session.ConnectAsync(cancellationTokenSource.Token));

            Assert.AreSame(rejection, exception);
            Assert.IsTrue(cancellationTokenSource.IsCancellationRequested);
            Assert.IsFalse(Session.IsConnected);
        }

        /// <summary>
        /// A key exchange without an algorithm in common with the server is decided by what the server sent, like the host key.
        /// </summary>
        [TestMethod]
        public async Task ConnectAsync_NoMatchingEncryptionAlgorithmWithTheTokenCanceled_ThrowsTheRejection()
        {
            var rejection = new SshConnectionException("No matching client encryption algorithm (server offers 3des-cbc)", DisconnectReason.KeyExchangeFailed);

            var exception = await ConnectFailingDuringKeyExchangeAsync<SshConnectionException>(rejection);

            Assert.AreSame(rejection, exception);
        }

        /// <summary>
        /// What closing the socket makes the waits throw ("Client not connected.", a connection lost): with the token canceled,
        /// the connect was canceled.
        /// </summary>
        [TestMethod]
        public async Task ConnectAsync_ConnectionLostWithTheTokenCanceled_ThrowsOperationCanceledException()
        {
            var lost = new SshConnectionException("An established connection was aborted by the server.", DisconnectReason.ConnectionLost);

            var exception = await ConnectFailingDuringKeyExchangeAsync<OperationCanceledException>(lost);

            Assert.AreSame(lost, exception.InnerException);
        }

        [TestMethod]
        public async Task ConnectAsync_ClientNotConnectedWithTheTokenCanceled_ThrowsOperationCanceledException()
        {
            var notConnected = new SshConnectionException("Client not connected.");

            var exception = await ConnectFailingDuringKeyExchangeAsync<OperationCanceledException>(notConnected);

            Assert.AreSame(notConnected, exception.InnerException);
        }

        /// <summary>
        /// The key exchange fails with <paramref name="failure"/> (on the thread that receives the messages of the server) and the
        /// token is canceled on the thread that connects, after the failure reached it and before it is classified.
        /// </summary>
        private async Task<TException> ConnectFailingDuringKeyExchangeAsync<TException>(Exception failure)
            where TException : Exception
        {
            using var cancellationTokenSource = new CancellationTokenSource();
            _ = KeyExchangeMock.Setup(p => p.Start(Session, It.IsAny<KeyExchangeInitMessage>(), It.IsAny<bool>()))
                               .Throws(failure);
            Session.ConnectFailingForTesting = cancellationTokenSource.Cancel;

            var exception = await Assert.ThrowsExactlyAsync<TException>(() => Session.ConnectAsync(cancellationTokenSource.Token));

            Assert.IsTrue(cancellationTokenSource.IsCancellationRequested);
            Assert.IsFalse(Session.IsConnected);
            return exception;
        }
    }
}
