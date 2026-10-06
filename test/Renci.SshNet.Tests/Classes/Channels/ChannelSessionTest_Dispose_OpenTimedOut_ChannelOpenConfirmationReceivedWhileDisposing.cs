using System;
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
    /// The server confirms the open of the channel after <see cref="ChannelSession.Open()"/> stopped waiting for it,
    /// while another thread disposes the channel: the message listener thread then closes the channel on the server
    /// while disposing the channel closes it too. Both check that the close message was not sent
    /// before sending it, but only one SSH_MSG_CHANNEL_CLOSE message may be sent.
    /// </summary>
    [TestClass]
    public class ChannelSessionTest_Dispose_OpenTimedOut_ChannelOpenConfirmationReceivedWhileDisposing : ChannelSessionTestBase
    {
        private static readonly TimeSpan WaitTimeout = TimeSpan.FromSeconds(5);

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
        private ManualResetEvent _channelCloseMessageSent;
        private int _listenerThreadId;
        private int _isListenerGateArmed;
        private Task _dispose;
        private Task _openConfirmation;
        private bool _isDisposeCompleted;
        private bool _isOpenConfirmationCompleted;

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
            _channelCloseMessageSent = new ManualResetEvent(false);
        }

        protected override void SetupMocks()
        {
            SessionMock.Setup(p => p.ConnectionInfo).Returns(ConnectionInfoMock.Object);
            ConnectionInfoMock.Setup(p => p.RetryAttempts).Returns(1);
            ConnectionInfoMock.Setup(p => p.ChannelCloseTimeout).Returns(_channelCloseTimeout);
            SessionMock.Setup(p => p.SessionSemaphore).Returns(_sessionSemaphore);
            SessionMock.Setup(p => p.SendMessage(It.Is<ChannelOpenMessage>(m => m.LocalChannelNumber == _localChannelNumber)));
            SessionMock.Setup(p => p.WaitOnHandle(It.IsNotNull<WaitHandle>()))
                       .Throws(new SshOperationTimeoutException("Session operation has timed out"));

            SessionMock.Setup(p => p.IsConnected)
                       .Returns(() =>
                       {
                           // The message listener thread has processed the late confirmation and checks that the
                           // session is connected before closing the channel: let the channel be disposed and the
                           // close message be sent by the other thread at that moment.
                           if (Environment.CurrentManagedThreadId == _listenerThreadId && Interlocked.Exchange(ref _isListenerGateArmed, 0) == 1)
                           {
                               _dispose = Task.Run(_channel.Dispose);
                               Assert.IsTrue(_channelCloseMessageSent.WaitOne(WaitTimeout));
                           }

                           return true;
                       });
            SessionMock.Setup(p => p.TrySendMessage(It.Is<ChannelEofMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)))
                       .Returns(true);
            SessionMock.Setup(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)))
                       .Callback(() => _channelCloseMessageSent.Set())
                       .Returns(true);
            SessionMock.Setup(p => p.TryWait(It.IsAny<EventWaitHandle>(), _channelCloseTimeout))
                       .Callback<WaitHandle, TimeSpan>((waitHandle, channelCloseTimeout) =>
                       {
                           // The server closes the channel once the late confirmation has been processed.
                           _ = ((IAsyncResult)_openConfirmation).AsyncWaitHandle.WaitOne(WaitTimeout);
                           SessionMock.Raise(
                               s => s.ChannelCloseReceived += null,
                               new MessageEventArgs<ChannelCloseMessage>(new ChannelCloseMessage(_localChannelNumber)));
                       })
                       .Returns(WaitResult.Success);
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelSession(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
            _ = Assert.ThrowsExactly<SshOperationTimeoutException>(_channel.Open);
        }

        protected override void Act()
        {
            _isListenerGateArmed = 1;
            _openConfirmation = Task.Run(() =>
            {
                _listenerThreadId = Environment.CurrentManagedThreadId;
                SessionMock.Raise(
                    s => s.ChannelOpenConfirmationReceived += null,
                    new MessageEventArgs<ChannelOpenConfirmationMessage>(
                        new ChannelOpenConfirmationMessage(_localChannelNumber, _remoteWindowSize, _remotePacketSize, _remoteChannelNumber)));
            });

            _isOpenConfirmationCompleted = _openConfirmation.Wait(WaitTimeout);
            _isDisposeCompleted = _dispose is not null && _dispose.Wait(WaitTimeout);
        }

        [TestMethod]
        public void OpenConfirmationAndDisposeShouldComplete()
        {
            Assert.IsTrue(_isOpenConfirmationCompleted);
            Assert.IsTrue(_isDisposeCompleted);
        }

        [TestMethod]
        public void ChannelCloseMessageShouldBeSentOnce()
        {
            SessionMock.Verify(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)), Times.Once);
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
    }
}
