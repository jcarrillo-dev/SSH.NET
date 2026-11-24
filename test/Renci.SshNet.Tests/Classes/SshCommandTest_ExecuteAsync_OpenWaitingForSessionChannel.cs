using System;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// Opening the channel of a command may wait for a session channel to become available: the cancellation token of
    /// <see cref="SshCommand.ExecuteAsync(CancellationToken)"/> and <see cref="SshCommand.CommandTimeout"/> must also
    /// end that wait.
    /// </summary>
    [TestClass]
    public class SshCommandTest_ExecuteAsync_OpenWaitingForSessionChannel
    {
        private static readonly TimeSpan WaitTimeout = TimeSpan.FromSeconds(10);

        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelSessionMock;
        private string _commandText;
        private SshCommand _sshCommand;

        [TestInitialize]
        public void Setup()
        {
            _sessionMock = new Mock<ISession>(MockBehavior.Strict);
            _ = _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _commandText = new Random().Next().ToString(CultureInfo.InvariantCulture);
            _channelSessionMock = new Mock<IChannelSession>(MockBehavior.Strict);

            _ = _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelSessionMock.Object);

            // No session channel becomes available: the open waits until its token is canceled.
            _ = _channelSessionMock.Setup(p => p.Open(It.IsAny<CancellationToken>()))
                                   .Callback<CancellationToken>(token =>
                                   {
                                       Assert.IsTrue(token.CanBeCanceled);
                                       _ = token.WaitHandle.WaitOne(WaitTimeout);
                                       token.ThrowIfCancellationRequested();
                                   });
            _ = _channelSessionMock.Setup(p => p.Dispose());

            _sshCommand = new SshCommand(_sessionMock.Object, _commandText, Encoding.UTF8);
        }

        [TestCleanup]
        public void TearDown()
        {
            _sshCommand?.Dispose();
        }

        [TestMethod]
        public async Task ExecuteAsyncShouldThrowOperationCanceledExceptionWhenCanceled()
        {
            using var cancellationTokenSource = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

            var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => _sshCommand.ExecuteAsync(cancellationTokenSource.Token));

            Assert.AreEqual(cancellationTokenSource.Token, exception.CancellationToken);
            _channelSessionMock.Verify(p => p.SendExecRequest(It.IsAny<string>()), Times.Never);
        }

        [TestMethod]
        public void ExecuteShouldThrowSshOperationTimeoutExceptionWhenCommandTimeoutExpires()
        {
            _sshCommand.CommandTimeout = TimeSpan.FromMilliseconds(200);

            var exception = Assert.ThrowsExactly<SshOperationTimeoutException>(_sshCommand.Execute);

            Assert.AreEqual($"Command '{_commandText}' timed out. (CommandTimeout: {_sshCommand.CommandTimeout}).", exception.Message);
            _channelSessionMock.Verify(p => p.SendExecRequest(It.IsAny<string>()), Times.Never);
        }

        // The timeout ends the open by canceling it: the exception carries that cancellation, which is not the one of a
        // token of the caller (there is none).
        [TestMethod]
        public void ExecuteShouldThrowSshOperationTimeoutExceptionWithTheCancellationOfTheOpenAsItsInnerException()
        {
            _sshCommand.CommandTimeout = TimeSpan.FromMilliseconds(200);

            var exception = Assert.ThrowsExactly<SshOperationTimeoutException>(_sshCommand.Execute);

            var inner = Assert.IsInstanceOfType<OperationCanceledException>(exception.InnerException);
            Assert.IsTrue(inner.CancellationToken.IsCancellationRequested, "The inner exception is not the cancellation of the open.");
        }
    }
}
