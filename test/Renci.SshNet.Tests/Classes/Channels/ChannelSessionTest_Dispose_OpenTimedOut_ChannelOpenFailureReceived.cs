using System;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// The server rejects the open of the channel after <see cref="ChannelSession.Open()"/> stopped waiting for it and
    /// the channel was disposed: the disposal completes, and there is nothing to close.
    /// </summary>
    [TestClass]
    public class ChannelSessionTest_Dispose_OpenTimedOut_ChannelOpenFailureReceived : ChannelSessionTestBase
    {
        private ChannelSession _channel;
        private uint _localChannelNumber;
        private uint _localWindowSize;
        private uint _localPacketSize;
        private uint _remoteChannelNumber;
        private SemaphoreSlim _sessionSemaphore;
        private int _initialSessionSemaphoreCount;

        protected override void SetupData()
        {
            var random = new Random();

            _localChannelNumber = (uint)random.Next(0, int.MaxValue);
            _localWindowSize = (uint)random.Next(2000, 3000);
            _localPacketSize = (uint)random.Next(1000, 2000);
            _remoteChannelNumber = (uint)random.Next(0, int.MaxValue);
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
                       .Throws(new SshOperationTimeoutException("Session operation has timed out"));
            SessionMock.Setup(p => p.IsConnected).Returns(true);
            SessionMock.Setup(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)))
                       .Returns(true);
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelSession(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
            _ = Assert.ThrowsExactly<SshOperationTimeoutException>(_channel.Open);
            _channel.Dispose();
        }

        protected override void Act()
        {
            SessionMock.Raise(
                s => s.ChannelOpenFailureReceived += null,
                new MessageEventArgs<ChannelOpenFailureMessage>(
                    new ChannelOpenFailureMessage(_localChannelNumber, "open failed", ChannelOpenFailureMessage.AdministrativelyProhibited)));
        }

        [TestMethod]
        public void ChannelCloseMessageShouldNeverBeSent()
        {
            SessionMock.Verify(p => p.TrySendMessage(It.IsAny<ChannelCloseMessage>()), Times.Never);
        }

        [TestMethod]
        public void ChannelShouldHaveUnsubscribedFromSessionEvents()
        {
            SessionMock.VerifyRemove(s => s.ChannelOpenConfirmationReceived -= It.IsAny<EventHandler<MessageEventArgs<ChannelOpenConfirmationMessage>>>(), Times.Once);
            SessionMock.VerifyRemove(s => s.ChannelCloseReceived -= It.IsAny<EventHandler<MessageEventArgs<ChannelCloseMessage>>>(), Times.Once);
        }

        [TestMethod]
        public void CurrentCountOfSessionSemaphoreShouldBeEqualToInitialCount()
        {
            Assert.AreEqual(_initialSessionSemaphoreCount, _sessionSemaphore.CurrentCount);
        }

        [TestMethod]
        public void IsOpenShouldReturnFalse()
        {
            Assert.IsFalse(_channel.IsOpen);
        }

        [TestMethod]
        public void TryWaitOnSessionShouldNeverBeInvoked()
        {
            SessionMock.Verify(p => p.TryWait(It.IsAny<WaitHandle>(), It.IsAny<TimeSpan>()), Times.Never);
        }
    }
}
