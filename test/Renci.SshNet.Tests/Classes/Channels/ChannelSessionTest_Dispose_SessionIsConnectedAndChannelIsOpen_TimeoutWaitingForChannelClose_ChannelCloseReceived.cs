using System;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// The server closes the channel after the wait for its SSH_MSG_CHANNEL_CLOSE message timed out in Dispose: until
    /// then the server still counts the channel towards its sessions, so the session semaphore must only be released,
    /// and the channel disposed, when the message arrives.
    /// </summary>
    [TestClass]
    public class ChannelSessionTest_Dispose_SessionIsConnectedAndChannelIsOpen_TimeoutWaitingForChannelClose_ChannelCloseReceived : ChannelSessionTestBase
    {
        private ChannelSession _channel;
        private uint _localChannelNumber;
        private uint _localWindowSize;
        private uint _localPacketSize;
        private uint _remoteChannelNumber;
        private uint _remoteWindowSize;
        private uint _remotePacketSize;
        private TimeSpan _channelCloseTimeout;
        private SemaphoreSlim _sessionSemaphore;
        private int _initialSessionSemaphoreCount;
        private int _sessionSemaphoreCountAfterDispose;

        protected override void SetupData()
        {
            var random = new Random();

            _localChannelNumber = (uint)random.Next(0, int.MaxValue);
            _localWindowSize = (uint)random.Next(2000, 3000);
            _localPacketSize = (uint)random.Next(1000, 2000);
            _remoteChannelNumber = (uint)random.Next(0, int.MaxValue);
            _remoteWindowSize = (uint)random.Next(0, int.MaxValue);
            _remotePacketSize = (uint)random.Next(100, 200);
            _channelCloseTimeout = TimeSpan.FromSeconds(random.Next(10, 20));
            _initialSessionSemaphoreCount = random.Next(10, 20);
            _sessionSemaphore = new SemaphoreSlim(_initialSessionSemaphoreCount);
        }

        protected override void SetupMocks()
        {
            var sequence = new MockSequence();

            SessionMock.InSequence(sequence).Setup(p => p.ConnectionInfo).Returns(ConnectionInfoMock.Object);
            ConnectionInfoMock.InSequence(sequence).Setup(p => p.RetryAttempts).Returns(1);
            SessionMock.Setup(p => p.SessionSemaphore).Returns(_sessionSemaphore);
            SessionMock.InSequence(sequence)
                       .Setup(p => p.SendMessage(It.Is<ChannelOpenMessage>(m => m.LocalChannelNumber == _localChannelNumber)));
            SessionMock.InSequence(sequence)
                       .Setup(p => p.WaitOnHandle(It.IsNotNull<WaitHandle>()))
                       .Callback<WaitHandle>(
                           w =>
                           {
                               SessionMock.Raise(
                                   s => s.ChannelOpenConfirmationReceived += null,
                                   new MessageEventArgs<ChannelOpenConfirmationMessage>(
                                       new ChannelOpenConfirmationMessage(
                                           _localChannelNumber,
                                           _remoteWindowSize,
                                           _remotePacketSize,
                                           _remoteChannelNumber)));
                               w.WaitOne();
                           });
            SessionMock.Setup(p => p.IsConnected).Returns(true);
            SessionMock.InSequence(sequence)
                       .Setup(p => p.TrySendMessage(It.Is<ChannelEofMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)))
                       .Returns(true);
            SessionMock.InSequence(sequence)
                       .Setup(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)))
                       .Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.ConnectionInfo).Returns(ConnectionInfoMock.Object);
            ConnectionInfoMock.InSequence(sequence).Setup(p => p.ChannelCloseTimeout).Returns(_channelCloseTimeout);
            SessionMock.InSequence(sequence)
                       .Setup(p => p.TryWait(It.IsNotNull<WaitHandle>(), _channelCloseTimeout))
                       .Returns(WaitResult.TimedOut);
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelSession(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
            _channel.Open();

            // The server does not send its SSH_MSG_CHANNEL_CLOSE within the ChannelCloseTimeout.
            _channel.Dispose();
            _sessionSemaphoreCountAfterDispose = _sessionSemaphore.CurrentCount;
        }

        protected override void Act()
        {
            SessionMock.Raise(
                s => s.ChannelCloseReceived += null,
                new MessageEventArgs<ChannelCloseMessage>(new ChannelCloseMessage(_localChannelNumber)));
        }

        [TestMethod]
        public void SessionSemaphoreShouldNotBeReleasedWhenTheWaitForChannelCloseTimesOut()
        {
            Assert.AreEqual(_initialSessionSemaphoreCount - 1, _sessionSemaphoreCountAfterDispose);
        }

        [TestMethod]
        public void SessionSemaphoreShouldBeReleasedWhenTheServerClosesTheChannel()
        {
            Assert.AreEqual(_initialSessionSemaphoreCount, _sessionSemaphore.CurrentCount);
        }

        [TestMethod]
        public void ChannelCloseMessageShouldBeSentOnce()
        {
            SessionMock.Verify(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)), Times.Once);
        }

        [TestMethod]
        public void ChannelShouldHaveUnsubscribedFromSessionEvents()
        {
            SessionMock.VerifyRemove(s => s.ChannelCloseReceived -= It.IsAny<EventHandler<MessageEventArgs<ChannelCloseMessage>>>(), Times.Once);
        }

        [TestMethod]
        public void IsOpenShouldReturnFalse()
        {
            Assert.IsFalse(_channel.IsOpen);
        }
    }
}
