using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Common;
using Renci.SshNet.Connection;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The cancellation token of <see cref="Session.ConnectAsync(CancellationToken)"/> must also be observed after the
    /// protocol version exchange, while waiting for the key exchange, the service accept and the authentication: a
    /// server that accepts the connection and then stops responding would otherwise hold the connect until
    /// <see cref="ConnectionInfo.Timeout"/> expires for each of these waits.
    /// </summary>
    [TestClass]
    public class SessionTest_ConnectAsync_CancelledDuringKeyExchange
    {
        private static readonly TimeSpan CancelAfter = TimeSpan.FromMilliseconds(200);

        private Socket _serverListener;
        private Socket _serverSocket;
        private Socket _clientSocket;
        private Session _session;
        private List<ExceptionEventArgs> _errorOccurredRegister;

        [TestInitialize]
        public void Setup()
        {
            _serverListener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            _serverListener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            _serverListener.Listen(1);
            var serverEndPoint = (IPEndPoint)_serverListener.LocalEndPoint;

            var connectionInfo = new ConnectionInfo(
                serverEndPoint.Address.ToString(),
                serverEndPoint.Port,
                "user",
                new PasswordAuthenticationMethod("user", "password"))
            { Timeout = TimeSpan.FromSeconds(30) };

            _clientSocket = new DirectConnector(new SocketFactory(), NullLoggerFactory.Instance).Connect(connectionInfo);

            // The server accepts the connection, but never sends its SSH_MSG_KEXINIT.
            _serverSocket = _serverListener.Accept();

            var serviceFactoryMock = new Mock<IServiceFactory>(MockBehavior.Strict);
            var socketFactoryMock = new Mock<ISocketFactory>(MockBehavior.Strict);
            var connectorMock = new Mock<IConnector>(MockBehavior.Strict);
            var protocolVersionExchangeMock = new Mock<IProtocolVersionExchange>(MockBehavior.Strict);

            _ = serviceFactoryMock.Setup(p => p.CreateConnector(connectionInfo, socketFactoryMock.Object))
                                  .Returns(connectorMock.Object);
            _ = connectorMock.Setup(p => p.ConnectAsync(connectionInfo, It.IsAny<CancellationToken>()))
                             .ReturnsAsync(_clientSocket);
            _ = serviceFactoryMock.Setup(p => p.CreateProtocolVersionExchange())
                                  .Returns(protocolVersionExchangeMock.Object);
            _ = protocolVersionExchangeMock.Setup(p => p.StartAsync(It.IsAny<string>(), _clientSocket, It.IsAny<CancellationToken>()))
                                           .ReturnsAsync(new SshIdentification("2.0", "OurServerStub"));

            _errorOccurredRegister = new List<ExceptionEventArgs>();
            _session = new Session(connectionInfo, serviceFactoryMock.Object, socketFactoryMock.Object);
            _session.ErrorOccured += (sender, args) => _errorOccurredRegister.Add(args);
        }

        [TestCleanup]
        public void TearDown()
        {
            _session?.Dispose();
            _serverSocket?.Dispose();
            _serverListener?.Dispose();
            _clientSocket?.Dispose();
        }

        [TestMethod]
        public async Task ConnectAsyncShouldThrowOperationCanceledExceptionWhenCancelledDuringKeyExchange()
        {
            using var cancellationTokenSource = new CancellationTokenSource(CancelAfter);
            var stopwatch = Stopwatch.StartNew();

            var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => _session.ConnectAsync(cancellationTokenSource.Token));

            stopwatch.Stop();
            Assert.AreEqual(cancellationTokenSource.Token, exception.CancellationToken);
            Assert.IsLessThan(TimeSpan.FromSeconds(10), stopwatch.Elapsed);
            Assert.IsFalse(_session.IsConnected);
            Assert.IsEmpty(_errorOccurredRegister);
        }

        [TestMethod]
        public async Task ConnectAsyncShouldCloseTheConnectionWhenCancelledDuringKeyExchange()
        {
            using var cancellationTokenSource = new CancellationTokenSource(CancelAfter);

            _ = await Assert.ThrowsAsync<OperationCanceledException>(() => _session.ConnectAsync(cancellationTokenSource.Token));

            // The server only receives the client identification and SSH_MSG_KEXINIT, and then the end of the stream.
            _serverSocket.ReceiveTimeout = 10000;
            var buffer = new byte[4096];
            int read;
            while ((read = _serverSocket.Receive(buffer)) > 0)
            {
            }

            Assert.AreEqual(0, read);
        }
    }
}
