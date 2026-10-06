using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// Opening a channel while no session channel is available waits for one up to <see cref="IConnectionInfo.Timeout"/>,
    /// which may be infinite: canceling the token passed to <see cref="ChannelSession.Open(CancellationToken)"/> must end
    /// that wait.
    /// </summary>
    [TestClass]
    public class ChannelSessionTest_Open_SessionSemaphoreNotAvailable_Cancelled : ChannelSessionTestBase
    {
        private static readonly TimeSpan CancelAfter = TimeSpan.FromMilliseconds(300);
        private static readonly TimeSpan OpenTimeout = TimeSpan.FromSeconds(10);

        private ChannelSession _channel;
        private uint _localChannelNumber;
        private uint _localWindowSize;
        private uint _localPacketSize;
        private SemaphoreSlim _sessionSemaphore;
        private CancellationTokenSource _cancellationTokenSource;
        private Exception _openException;
        private TimeSpan _openDuration;
        private bool _isOpenCompleted;

        protected override void SetupData()
        {
            var random = new Random();

            _localChannelNumber = (uint)random.Next(0, int.MaxValue);
            _localWindowSize = (uint)random.Next(2000, 3000);
            _localPacketSize = (uint)random.Next(1000, 2000);
            _sessionSemaphore = new SemaphoreSlim(0);
            _cancellationTokenSource = new CancellationTokenSource();
        }

        protected override void SetupMocks()
        {
            SessionMock.Setup(p => p.ConnectionInfo).Returns(ConnectionInfoMock.Object);
            ConnectionInfoMock.Setup(p => p.RetryAttempts).Returns(1);
            ConnectionInfoMock.Setup(p => p.Timeout).Returns(Timeout.InfiniteTimeSpan);
            SessionMock.Setup(p => p.SessionSemaphore).Returns(_sessionSemaphore);
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelSession(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
        }

        protected override void Act()
        {
            _cancellationTokenSource.CancelAfter(CancelAfter);

            var stopwatch = Stopwatch.StartNew();
            var open = Task.Run(() => _channel.Open(_cancellationTokenSource.Token));
            _isOpenCompleted = ((IAsyncResult)open).AsyncWaitHandle.WaitOne(OpenTimeout);
            _openDuration = stopwatch.Elapsed;
            _openException = open.Exception?.InnerException;

            if (!_isOpenCompleted)
            {
                // Let the open that ignored the token stop waiting; it then fails on the strict session mock.
                _ = _sessionSemaphore.Release();
                _ = ((IAsyncResult)open).AsyncWaitHandle.WaitOne(OpenTimeout);
            }
        }

        [TestMethod]
        public void OpenShouldHaveThrownOperationCanceledExceptionForTheToken()
        {
            Assert.IsInstanceOfType<OperationCanceledException>(_openException);
            Assert.AreEqual(_cancellationTokenSource.Token, ((OperationCanceledException)_openException).CancellationToken);
        }

        [TestMethod]
        public void OpenShouldHaveStoppedWaitingWhenTheTokenWasCanceled()
        {
            Assert.IsTrue(_isOpenCompleted);
            Assert.IsLessThan(OpenTimeout, _openDuration);
        }

        [TestMethod]
        public void ChannelOpenMessageShouldNeverBeSent()
        {
            SessionMock.Verify(p => p.SendMessage(It.IsAny<ChannelOpenMessage>()), Times.Never);
        }

        [TestMethod]
        public void SessionSemaphoreShouldNotHaveBeenReleased()
        {
            Assert.AreEqual(0, _sessionSemaphore.CurrentCount);
        }

        [TestMethod]
        public void OpenShouldWaitAgainForASessionChannel()
        {
            // The channel did not obtain the semaphore: a new attempt waits for it again, and sends the open message
            // once a session channel is available.
            SessionMock.Setup(p => p.SendMessage(It.Is<ChannelOpenMessage>(m => m.LocalChannelNumber == _localChannelNumber)));
            SessionMock.Setup(p => p.WaitOnHandle(It.IsNotNull<WaitHandle>()))
                       .Throws(new SshOperationTimeoutException("Session operation has timed out"));
            SessionMock.Setup(p => p.IsConnected).Returns(true);
            _ = _sessionSemaphore.Release();

            _ = Assert.ThrowsExactly<SshOperationTimeoutException>(_channel.Open);

            SessionMock.Verify(p => p.SendMessage(It.Is<ChannelOpenMessage>(m => m.LocalChannelNumber == _localChannelNumber)), Times.Once);
        }
    }
}
