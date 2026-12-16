using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Connection;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The wait for the key exchange can end without an exception when the session is disconnecting and the wait times out:
    /// <see cref="Session.ConnectAsync(CancellationToken)"/> then disconnects and, if the token was canceled in the meantime
    /// (its callback closes the socket), it reports the cancellation instead of returning as if the connect had succeeded
    /// with a session that is not connected. The window is made with the session in the disconnecting state, a short
    /// <see cref="ConnectionInfo.Timeout"/> set once the server identified itself (it never sends its SSH_MSG_KEXINIT), and
    /// the token canceled from the log line of the disconnect that follows (a logger of the connection).
    /// </summary>
    [TestClass]
    public class SessionTest_ConnectAsync_CancelledAfterKeyExchangeWait
    {
        private Socket _serverListener;
        private Socket _serverSocket;
        private Socket _clientSocket;
        private CancellationTokenSource _cancellationTokenSource;
        private Session _session;

        [TestInitialize]
        public void Setup()
        {
            _serverListener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            _serverListener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            _serverListener.Listen(1);
            var serverEndPoint = (IPEndPoint)_serverListener.LocalEndPoint;

            _cancellationTokenSource = new CancellationTokenSource();
            var connectionInfo = new ConnectionInfo(
                serverEndPoint.Address.ToString(),
                serverEndPoint.Port,
                "user",
                new PasswordAuthenticationMethod("user", "password"))
            {
                Timeout = TimeSpan.FromSeconds(30),
                LoggerFactory = new CancelOnDisconnectLoggerFactory(_cancellationTokenSource),
            };

            _clientSocket = new DirectConnector(new SocketFactory(), NullLoggerFactory.Instance).Connect(connectionInfo);

            // The server accepts the connection and identifies itself, but never sends its SSH_MSG_KEXINIT.
            _serverSocket = _serverListener.Accept();
            _ = _serverSocket.Send(Encoding.ASCII.GetBytes("SSH-2.0-OurServerStub\r\n"));

            var serviceFactoryMock = new Mock<IServiceFactory>(MockBehavior.Strict);
            var socketFactoryMock = new Mock<ISocketFactory>(MockBehavior.Strict);
            var connectorMock = new Mock<IConnector>(MockBehavior.Strict);

            _ = serviceFactoryMock.Setup(p => p.CreateConnector(connectionInfo, socketFactoryMock.Object))
                                  .Returns(connectorMock.Object);
            _ = connectorMock.Setup(p => p.ConnectAsync(connectionInfo, It.IsAny<CancellationToken>()))
                             .ReturnsAsync(_clientSocket);

            _session = new Session(connectionInfo, serviceFactoryMock.Object, socketFactoryMock.Object);
            _session.ServerIdentificationReceived += (sender, args) =>
                {
                    // The session is disconnecting (as when the server disconnects) and the wait for the key exchange ends
                    // at its timeout without an exception.
                    ((ISession)_session).OnDisconnecting();
                    connectionInfo.Timeout = TimeSpan.FromMilliseconds(50);
                };
        }

        [TestCleanup]
        public void TearDown()
        {
            _session?.Dispose();
            _serverSocket?.Dispose();
            _serverListener?.Dispose();
            _clientSocket?.Dispose();
            _cancellationTokenSource?.Dispose();
        }

        [TestMethod]
        public async Task ConnectAsync_CanceledWhileTheWaitEnds_ThrowsOperationCanceledException()
        {
            var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => _session.ConnectAsync(_cancellationTokenSource.Token));

            Assert.AreEqual(_cancellationTokenSource.Token, exception.CancellationToken);
            Assert.IsFalse(_session.IsConnected);
        }

        /// <summary>
        /// A logger factory whose loggers cancel the token when the session logs that it disconnects.
        /// </summary>
        private sealed class CancelOnDisconnectLoggerFactory : ILoggerFactory
        {
            private readonly CancellationTokenSource _cancellationTokenSource;

            public CancelOnDisconnectLoggerFactory(CancellationTokenSource cancellationTokenSource)
            {
                _cancellationTokenSource = cancellationTokenSource;
            }

            public void AddProvider(ILoggerProvider provider)
            {
            }

            public ILogger CreateLogger(string categoryName)
            {
                return new CancelOnDisconnectLogger(_cancellationTokenSource);
            }

            public void Dispose()
            {
            }
        }

        private sealed class CancelOnDisconnectLogger : ILogger
        {
            private readonly CancellationTokenSource _cancellationTokenSource;

            public CancelOnDisconnectLogger(CancellationTokenSource cancellationTokenSource)
            {
                _cancellationTokenSource = cancellationTokenSource;
            }

            public IDisposable BeginScope<TState>(TState state)
                where TState : notnull
            {
                return null;
            }

            public bool IsEnabled(LogLevel logLevel)
            {
                return true;
            }

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception, Func<TState, Exception, string> formatter)
            {
                if (formatter(state, exception).EndsWith("Disconnecting session.", StringComparison.Ordinal))
                {
                    _cancellationTokenSource.Cancel();
                }
            }
        }
    }
}
