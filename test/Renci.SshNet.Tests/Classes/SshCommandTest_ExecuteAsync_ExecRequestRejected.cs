using System;
using System.Globalization;
using System.Text;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The server answers the exec request with a failure (for example, OpenSSH for Windows when the command does not fit
    /// in a Windows command line) and keeps the channel open: the command must fail at once instead of waiting for a
    /// channel close that does not come.
    /// </summary>
    [TestClass]
    public class SshCommandTest_ExecuteAsync_ExecRequestRejected
    {
        private const string ExpectedMessage = "The request to execute the command was not accepted by the server. Consult the server log for more information.";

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
            _ = _channelSessionMock.Setup(p => p.Open(It.IsAny<System.Threading.CancellationToken>()));
            _ = _channelSessionMock.Setup(p => p.SendExecRequest(_commandText)).Returns(false);
            _ = _channelSessionMock.Setup(p => p.Dispose());

            _sshCommand = new SshCommand(_sessionMock.Object, _commandText, Encoding.UTF8);
        }

        [TestCleanup]
        public void TearDown()
        {
            _sshCommand?.Dispose();
        }

        [TestMethod]
        [Timeout(10000)]
        public async Task ExecuteAsyncShouldThrowSshExecRequestRejectedExceptionAndEndTheOutput()
        {
            var exception = await Assert.ThrowsExactlyAsync<SshExecRequestRejectedException>(() => _sshCommand.ExecuteAsync());

            Assert.AreEqual(ExpectedMessage, exception.Message);
            Assert.AreEqual(-1, _sshCommand.OutputStream.ReadByte());
            Assert.AreEqual(-1, _sshCommand.ExtendedOutputStream.ReadByte());
            Assert.IsNull(_sshCommand.ExitStatus);
            _channelSessionMock.Verify(p => p.Dispose(), Times.AtLeastOnce);
        }

        [TestMethod]
        [Timeout(10000)]
        public void ExecuteShouldThrowSshExecRequestRejectedException()
        {
            var exception = Assert.ThrowsExactly<SshExecRequestRejectedException>(() => _sshCommand.Execute());

            Assert.AreEqual(ExpectedMessage, exception.Message);
        }

        [TestMethod]
        [Timeout(10000)]
        public void BeginExecuteShouldThrowSshExecRequestRejectedException()
        {
            var exception = Assert.ThrowsExactly<SshExecRequestRejectedException>(() => _sshCommand.BeginExecute());

            Assert.AreEqual(ExpectedMessage, exception.Message);
        }

        /// <summary>
        /// The rejection is thrown synchronously: the task that the command completes with the same exception must not end
        /// up as an unobserved task exception.
        /// </summary>
        [TestMethod]
        [Timeout(30000)]
        public void RejectionShouldNotLeaveAnUnobservedTaskException()
        {
            var unobserved = 0;
            void OnUnobserved(object sender, UnobservedTaskExceptionEventArgs e)
            {
                if (e.Exception.InnerException is SshExecRequestRejectedException)
                {
                    _ = System.Threading.Interlocked.Increment(ref unobserved);
                }
            }

            TaskScheduler.UnobservedTaskException += OnUnobserved;
            try
            {
                for (var i = 0; i < 20; i++)
                {
                    RejectAndForget();
                }

                for (var i = 0; i < 3; i++)
                {
                    GC.Collect();
                    GC.WaitForPendingFinalizers();
                }

                Assert.AreEqual(0, unobserved);
            }
            finally
            {
                TaskScheduler.UnobservedTaskException -= OnUnobserved;
            }
        }

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        private void RejectAndForget()
        {
            using var command = new SshCommand(_sessionMock.Object, _commandText, Encoding.UTF8);
            _ = Assert.ThrowsExactly<SshExecRequestRejectedException>(() => command.ExecuteAsync());
        }
    }
}
