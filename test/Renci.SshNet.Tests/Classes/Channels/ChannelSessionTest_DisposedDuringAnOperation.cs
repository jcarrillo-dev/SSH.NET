using System;
using System.Threading;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// A session channel that another thread disposes while an operation is about to wait on it (the session that
    /// disconnects disposes the channel of a shell that is still opening): the operation fails as on a disposed channel,
    /// with <see cref="ObjectDisposedException"/>, never with a <see cref="NullReferenceException"/> or with the
    /// <see cref="ArgumentNullException"/> that the session gives for a wait handle that the disposal took away.
    /// </summary>
    [TestClass]
    public class ChannelSessionTest_DisposedDuringAnOperation
    {
        private Mock<ISession> _sessionMock;
        private ChannelSession _channel;

        [TestInitialize]
        public void Setup()
        {
            var connectionInfoMock = new Mock<IConnectionInfo>();
            connectionInfoMock.Setup(p => p.RetryAttempts).Returns(1);
            connectionInfoMock.Setup(p => p.Timeout).Returns(TimeSpan.FromSeconds(10));
            connectionInfoMock.Setup(p => p.ChannelCloseTimeout).Returns(TimeSpan.FromSeconds(1));

            _sessionMock = new Mock<ISession>();
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _sessionMock.Setup(p => p.ConnectionInfo).Returns(connectionInfoMock.Object);
            _sessionMock.Setup(p => p.SessionSemaphore).Returns(new SemaphoreSlim(1));

            // As Session.WaitOnHandle does for a wait handle that is null.
            _sessionMock.Setup(p => p.WaitOnHandle(It.Is<WaitHandle>(h => h == null))).Throws(new ArgumentNullException("waitHandle"));

            _channel = new ChannelSession(_sessionMock.Object, localChannelNumber: 1, localWindowSize: 1000, localPacketSize: 1000);
        }

        [TestMethod]
        public void Open_DisposedBefore_ThrowsObjectDisposedException()
        {
            _channel.Dispose();

            _ = Assert.ThrowsExactly<ObjectDisposedException>(_channel.Open);
            _sessionMock.Verify(p => p.WaitOnHandle(It.Is<WaitHandle>(h => h == null)), Times.Never);
        }

        [TestMethod]
        public void SendExecRequest_DisposedBefore_ThrowsObjectDisposedException()
        {
            _channel.Dispose();

            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _channel.SendExecRequest("ls"));
        }

        [TestMethod]
        public void SendPseudoTerminalRequest_DisposedBefore_ThrowsObjectDisposedException()
        {
            _channel.Dispose();

            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _channel.SendPseudoTerminalRequest("dumb", 80, 24, 0, 0, new System.Collections.Generic.Dictionary<Renci.SshNet.Common.TerminalModes, uint>()));
        }
    }
}
