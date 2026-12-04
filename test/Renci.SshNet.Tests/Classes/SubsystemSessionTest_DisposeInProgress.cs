using System;
using System.Threading;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A subsystem session whose disposal is still closing its channel (which waits for the server) is already disposed
    /// for the operations of other threads: they fail with <see cref="ObjectDisposedException"/>, not with a
    /// <see cref="NullReferenceException"/> for the channel that the disposal took away, nor as a session that was never
    /// opened. Also when closing the channel fails, and when the session is disposed while it connects.
    /// </summary>
    [TestClass]
    public class SubsystemSessionTest_DisposeInProgress
    {
        private const string SubsystemName = "sftp";

        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelMock;
        private SubsystemSessionStub _subsystemSession;

        [TestInitialize]
        public void Setup()
        {
            _sessionMock = new Mock<ISession>();
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _channelMock = new Mock<IChannelSession>();
            _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelMock.Object);
            _channelMock.Setup(p => p.SendSubsystemRequest(SubsystemName)).Returns(true);
            _channelMock.Setup(p => p.IsOpen).Returns(true);

            _subsystemSession = new SubsystemSessionStub(_sessionMock.Object, SubsystemName, Timeout.Infinite);
        }

        [TestMethod]
        public void Channel_WhileTheDisposalClosesTheChannel_ThrowsObjectDisposedException()
        {
            _subsystemSession.Connect();

            WhileTheDisposalClosesTheChannel(() =>
            {
                _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _subsystemSession.Channel);
            });
        }

        [TestMethod]
        public void SendData_WhileTheDisposalClosesTheChannel_ThrowsObjectDisposedException()
        {
            _subsystemSession.Connect();

            WhileTheDisposalClosesTheChannel(() =>
            {
                _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _subsystemSession.SendData([1, 2, 3]));
            });
        }

        [TestMethod]
        public void IsOpen_WhileTheDisposalClosesTheChannel_IsFalse()
        {
            _subsystemSession.Connect();

            WhileTheDisposalClosesTheChannel(() =>
            {
                Assert.IsFalse(_subsystemSession.IsOpen);
            });
        }

        // SendData found the session not disposed and read the channel, and the session is disposed while it asks the
        // channel whether it is open (here, on the same thread, from IsOpen of the channel): the channel it read is closed
        // because of that disposal, and SendData fails as on a disposed session, not as on one that was never opened.
        [TestMethod]
        public void SendData_DisposedWhileItChecksTheChannel_ThrowsObjectDisposedException()
        {
            _subsystemSession.Connect();
            var isDisposing = false;
            _channelMock.Setup(p => p.IsOpen).Returns(() =>
            {
                if (!isDisposing)
                {
                    isDisposing = true;
                    _subsystemSession.Dispose();
                }

                return false;
            });

            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _subsystemSession.SendData([1, 2, 3]));
            Assert.IsTrue(isDisposing, "The session was not disposed while SendData checked the channel.");
        }

        [TestMethod]
        public void Channel_TheCloseOfTheChannelThrew_ThrowsObjectDisposedException()
        {
            _subsystemSession.Connect();
            _channelMock.Setup(p => p.Dispose()).Throws(new InvalidOperationException("The close of the channel failed."));

            _ = Assert.ThrowsExactly<InvalidOperationException>(_subsystemSession.Dispose);

            // The session is disposed all the same: what uses it afterwards does not find a channel that is gone.
            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _subsystemSession.Channel);
            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _subsystemSession.SendData([1, 2, 3]));
            using (var handle = new ManualResetEvent(initialState: false))
            {
                _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _subsystemSession.WaitOnHandle(handle, 1000));
            }
        }

        [TestMethod]
        public void Connect_DisposedWhileTheChannelOpens_ThrowsObjectDisposedException()
        {
            // Another thread disposes the session while the channel opens: here, from the open itself.
            _channelMock.Setup(p => p.Open()).Callback(_subsystemSession.Dispose);

            _ = Assert.ThrowsExactly<ObjectDisposedException>(_subsystemSession.Connect);

            Assert.AreEqual(0, _subsystemSession.OnChannelOpenInvocationCount, "The subsystem started on a disposed session.");
            _channelMock.Verify(p => p.SendSubsystemRequest(SubsystemName), Times.Never());
        }

        // Disposes the session on another thread and runs the check while that disposal is closing the channel (closing it
        // waits for the server, without a limit when the close timeout is infinite).
        private void WhileTheDisposalClosesTheChannel(Action check)
        {
            using var closing = new ManualResetEventSlim();
            using var releaseClose = new ManualResetEventSlim();
            _channelMock.Setup(p => p.Dispose()).Callback(() =>
            {
                closing.Set();
                _ = releaseClose.Wait(Bound);
            });

            Exception disposalFailure = null;
            var disposal = new Thread(() =>
            {
                try
                {
                    _subsystemSession.Dispose();
                }
                catch (Exception ex)
                {
                    disposalFailure = ex;
                }
            });
            disposal.Start();

            try
            {
                Assert.IsTrue(closing.Wait(Bound), "The disposal did not reach the close of the channel.");
                check();
            }
            finally
            {
                releaseClose.Set();
                Assert.IsTrue(disposal.Join(Bound), "The disposal did not end.");
            }

            Assert.IsNull(disposalFailure, $"The disposal failed: {disposalFailure}");
        }
    }
}
