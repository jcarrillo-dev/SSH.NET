using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Messages;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// A channel whose close the server did not confirm within <see cref="IConnectionInfo.ChannelCloseTimeout"/> keeps
    /// the session semaphore until the server closes it. Opening another channel while no session channel is available
    /// must not wait for that without bound: it must give up after <see cref="IConnectionInfo.Timeout"/>, and succeed
    /// once the server closes the channel.
    /// </summary>
    [TestClass]
    public class ChannelSessionTest_Open_SessionSemaphoreKeptByChannelWaitingForServerClose : ChannelSessionTestBase
    {
        private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(300);
        private static readonly TimeSpan OpenTimeout = TimeSpan.FromSeconds(10);

        private ChannelSession _closingChannel;
        private ChannelSession _channel;
        private uint _closingLocalChannelNumber;
        private uint _closingRemoteChannelNumber;
        private uint _localChannelNumber;
        private uint _remoteChannelNumber;
        private uint _localWindowSize;
        private uint _localPacketSize;
        private uint _remoteWindowSize;
        private uint _remotePacketSize;
        private TimeSpan _channelCloseTimeout;
        private SemaphoreSlim _sessionSemaphore;
        private uint _lastOpenedLocalChannelNumber;
        private Exception _openException;
        private TimeSpan _openDuration;
        private bool _isOpenCompletedBeforeServerClose;
        private Exception _openAfterServerCloseException;

        protected override void SetupData()
        {
            var random = new Random();

            _closingLocalChannelNumber = (uint)random.Next(0, int.MaxValue / 2);
            _closingRemoteChannelNumber = (uint)random.Next(0, int.MaxValue / 2);
            _localChannelNumber = _closingLocalChannelNumber + 1;
            _remoteChannelNumber = _closingRemoteChannelNumber + 1;
            _localWindowSize = (uint)random.Next(2000, 3000);
            _localPacketSize = (uint)random.Next(1000, 2000);
            _remoteWindowSize = (uint)random.Next(0, int.MaxValue);
            _remotePacketSize = (uint)random.Next(100, 200);
            _channelCloseTimeout = TimeSpan.FromSeconds(random.Next(10, 20));

            // A single session channel, kept by the channel that is being closed.
            _sessionSemaphore = new SemaphoreSlim(1);
        }

        protected override void SetupMocks()
        {
            SessionMock.Setup(p => p.ConnectionInfo).Returns(ConnectionInfoMock.Object);
            ConnectionInfoMock.Setup(p => p.RetryAttempts).Returns(1);
            ConnectionInfoMock.Setup(p => p.Timeout).Returns(Timeout);
            ConnectionInfoMock.Setup(p => p.ChannelCloseTimeout).Returns(_channelCloseTimeout);
            SessionMock.Setup(p => p.SessionSemaphore).Returns(_sessionSemaphore);
            SessionMock.Setup(p => p.IsConnected).Returns(true);
            SessionMock.Setup(p => p.SendMessage(It.IsAny<ChannelOpenMessage>()))
                       .Callback<Message>(m => _lastOpenedLocalChannelNumber = ((ChannelOpenMessage)m).LocalChannelNumber);
            SessionMock.Setup(p => p.WaitOnHandle(It.IsNotNull<WaitHandle>()))
                       .Callback<WaitHandle>(
                           w =>
                           {
                               var remoteChannelNumber = _lastOpenedLocalChannelNumber == _closingLocalChannelNumber ? _closingRemoteChannelNumber : _remoteChannelNumber;
                               SessionMock.Raise(
                                   s => s.ChannelOpenConfirmationReceived += null,
                                   new MessageEventArgs<ChannelOpenConfirmationMessage>(
                                       new ChannelOpenConfirmationMessage(
                                           _lastOpenedLocalChannelNumber,
                                           _remoteWindowSize,
                                           _remotePacketSize,
                                           remoteChannelNumber)));

                               // Models a session with a finite timeout, so that the test fails instead of hanging
                               // when the open does not get a response.
                               if (!w.WaitOne(OpenTimeout))
                               {
                                   throw new SshOperationTimeoutException("Session operation has timed out");
                               }
                           });
            SessionMock.Setup(p => p.TrySendMessage(It.Is<ChannelEofMessage>(m => m.LocalChannelNumber == _closingRemoteChannelNumber)))
                       .Returns(true);
            SessionMock.Setup(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(m => m.LocalChannelNumber == _closingRemoteChannelNumber)))
                       .Returns(true);
            SessionMock.Setup(p => p.TryWait(It.IsNotNull<WaitHandle>(), _channelCloseTimeout))
                       .Returns(WaitResult.TimedOut);
        }

        protected override void Arrange()
        {
            base.Arrange();

            _closingChannel = new ChannelSession(SessionMock.Object, _closingLocalChannelNumber, _localWindowSize, _localPacketSize);
            _closingChannel.Open();

            // The server does not send its SSH_MSG_CHANNEL_CLOSE within the ChannelCloseTimeout.
            _closingChannel.Dispose();

            _channel = new ChannelSession(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
        }

        protected override void Act()
        {
            var stopwatch = Stopwatch.StartNew();
            var open = Task.Run(_channel.Open);
            _isOpenCompletedBeforeServerClose = ((IAsyncResult)open).AsyncWaitHandle.WaitOne(OpenTimeout);
            _openDuration = stopwatch.Elapsed;
            _openException = open.Exception?.InnerException;

            // The server closes the channel, which releases the session semaphore (and lets an open that still waits
            // for it complete).
            SessionMock.Raise(
                s => s.ChannelCloseReceived += null,
                new MessageEventArgs<ChannelCloseMessage>(new ChannelCloseMessage(_closingLocalChannelNumber)));

            try
            {
                open.GetAwaiter().GetResult();
            }
            catch (SshOperationTimeoutException)
            {
                try
                {
                    _channel.Open();
                }
                catch (Exception ex)
                {
                    _openAfterServerCloseException = ex;
                }
            }
        }

        [TestMethod]
        public void OpenShouldHaveCompletedBeforeTheServerClosedTheChannel()
        {
            Assert.IsTrue(_isOpenCompletedBeforeServerClose);
        }

        [TestMethod]
        public void OpenShouldHaveThrownSshOperationTimeoutException()
        {
            Assert.IsInstanceOfType<SshOperationTimeoutException>(_openException);
            Assert.AreEqual(
                $"Timed out waiting for a session channel to become available (Timeout: {Timeout}): the maximum number of session channels are open, or are still being closed by the server.",
                _openException.Message);
        }

        [TestMethod]
        public void OpenShouldHaveWaitedForTheTimeout()
        {
            Assert.IsGreaterThanOrEqualTo(Timeout - TimeSpan.FromMilliseconds(50), _openDuration);
            Assert.IsLessThan(OpenTimeout, _openDuration);
        }

        [TestMethod]
        public void OpenShouldSucceedOnceTheServerClosesTheChannel()
        {
            Assert.IsNull(_openAfterServerCloseException);
            Assert.IsTrue(_channel.IsOpen);
        }

        [TestMethod]
        public void ChannelOpenMessageShouldOnlyBeSentOnceTheServerClosesTheChannel()
        {
            SessionMock.Verify(p => p.SendMessage(It.Is<ChannelOpenMessage>(m => m.LocalChannelNumber == _localChannelNumber)), Times.Once);
        }

        [TestMethod]
        public void SessionSemaphoreShouldBeHeldByTheOpenedChannel()
        {
            Assert.AreEqual(0, _sessionSemaphore.CurrentCount);
        }
    }
}
