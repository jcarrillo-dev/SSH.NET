using System;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Connection;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A cancellation that comes while the socket connects is a cancellation, also when the socket reports it with another
    /// exception: on Linux, <c>Socket.ConnectAsync</c> canceled just as the
    /// connect completes fails with a <see cref="SocketException"/> (<see cref="SocketError.OperationAborted"/>), not with an
    /// <see cref="OperationCanceledException"/>. A caller that counts failed connections (to back off from a server)
    /// would count its own cancellation as a failure of the server. A failure with the token not canceled stays as it is.
    /// </summary>
    [TestClass]
    public class SessionTest_ConnectAsync_CancelledDuringConnect
    {
        private ConnectionInfo _connectionInfo;
        private Mock<IConnector> _connectorMock;
        private Session _session;

        [TestInitialize]
        public void Setup()
        {
            _connectionInfo = new ConnectionInfo("127.0.0.1", 22, "user", new PasswordAuthenticationMethod("user", "password"));

            var serviceFactoryMock = new Mock<IServiceFactory>(MockBehavior.Strict);
            var socketFactoryMock = new Mock<ISocketFactory>(MockBehavior.Strict);
            _connectorMock = new Mock<IConnector>(MockBehavior.Strict);

            _ = serviceFactoryMock.Setup(p => p.CreateConnector(_connectionInfo, socketFactoryMock.Object))
                                  .Returns(_connectorMock.Object);

            _session = new Session(_connectionInfo, serviceFactoryMock.Object, socketFactoryMock.Object);
        }

        [TestCleanup]
        public void TearDown()
        {
            _session?.Dispose();
        }

        [TestMethod]
        public async Task ConnectAsync_SocketFailsWithTheTokenCanceled_ThrowsOperationCanceledException()
        {
            using var cancellationTokenSource = new CancellationTokenSource();
            var aborted = new SocketException((int)SocketError.OperationAborted);
            _ = _connectorMock.Setup(p => p.ConnectAsync(_connectionInfo, It.IsAny<CancellationToken>()))
                              .Returns(() =>
                                  {
                                      cancellationTokenSource.Cancel();
                                      return Task.FromException<Socket>(aborted);
                                  });

            var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => _session.ConnectAsync(cancellationTokenSource.Token));

            Assert.AreEqual(cancellationTokenSource.Token, exception.CancellationToken);
            Assert.AreSame(aborted, exception.InnerException);
            Assert.IsFalse(_session.IsConnected);
        }

        [TestMethod]
        public async Task ConnectAsync_SocketFailsWithTheTokenNotCanceled_ThrowsTheSocketException()
        {
            using var cancellationTokenSource = new CancellationTokenSource();
            var refused = new SocketException((int)SocketError.ConnectionRefused);
            _ = _connectorMock.Setup(p => p.ConnectAsync(_connectionInfo, It.IsAny<CancellationToken>()))
                              .Returns(() => Task.FromException<Socket>(refused));

            var exception = await Assert.ThrowsAsync<SocketException>(() => _session.ConnectAsync(cancellationTokenSource.Token));

            Assert.AreSame(refused, exception);
        }
    }
}
