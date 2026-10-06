using System;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// When the cancellation token of <see cref="Session.ConnectAsync(CancellationToken)"/> is canceled after the last
    /// wait for the server, the socket is closed while the connect completes: the connect must then throw instead of
    /// returning a session whose socket is closed.
    /// </summary>
    [TestClass]
    public class SessionTest_ConnectAsync_CancelledAfterAuthentication : SessionTest_ConnectingBase
    {
        [TestMethod]
        public async Task ConnectAsyncShouldThrowOperationCanceledException()
        {
            using var cancellationTokenSource = new CancellationTokenSource();
            _ = ClientAuthenticationMock.Setup(p => p.Authenticate(ConnectionInfo, Session))
                                        .Callback(cancellationTokenSource.Cancel);

            var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => Session.ConnectAsync(cancellationTokenSource.Token));

            Assert.AreEqual(cancellationTokenSource.Token, exception.CancellationToken);
            Assert.IsFalse(Session.IsConnected);
            Assert.IsEmpty(ErrorOccurredRegister);
        }
    }
}
