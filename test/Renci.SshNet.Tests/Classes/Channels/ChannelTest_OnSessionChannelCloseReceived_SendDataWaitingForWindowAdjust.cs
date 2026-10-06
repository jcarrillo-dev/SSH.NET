using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Common;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// A SendData waiting for the server to adjust an exhausted window must stop waiting when the server closes
    /// the channel: the window of a closed channel is never adjusted, and with an infinite
    /// <see cref="IConnectionInfo.Timeout"/> the send would otherwise never return.
    /// </summary>
    [TestClass]
    public class ChannelTest_OnSessionChannelCloseReceived_SendDataWaitingForWindowAdjust : ChannelTestBase
    {
        private static readonly TimeSpan WaitOnHandleTimeout = TimeSpan.FromSeconds(5);

        private uint _localChannelNumber;
        private uint _localWindowSize;
        private uint _localPacketSize;
        private uint _remoteChannelNumber;
        private uint _remotePacketSize;
        private TimeSpan _channelCloseTimeout;
        private ChannelStub _channel;
        private ManualResetEvent _waitingForWindowAdjust;
        private Task _sendData;
        private Stopwatch _sendDataTimer;

        protected override void SetupData()
        {
            var random = new Random();

            _localChannelNumber = (uint)random.Next(0, int.MaxValue);
            _localWindowSize = (uint)random.Next(0, int.MaxValue);
            _localPacketSize = (uint)random.Next(0, int.MaxValue);
            _remoteChannelNumber = (uint)random.Next(0, int.MaxValue);
            _remotePacketSize = (uint)random.Next(1000, int.MaxValue);
            _channelCloseTimeout = TimeSpan.FromSeconds(random.Next(10, 20));
            _waitingForWindowAdjust = new ManualResetEvent(false);
        }

        protected override void SetupMocks()
        {
            var sequence = new MockSequence();

            SessionMock.InSequence(sequence).Setup(p => p.IsConnected).Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(c => c.LocalChannelNumber == _remoteChannelNumber))).Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.ConnectionInfo).Returns(ConnectionInfoMock.Object);
            ConnectionInfoMock.InSequence(sequence).Setup(p => p.ChannelCloseTimeout).Returns(_channelCloseTimeout);
            SessionMock.InSequence(sequence).Setup(p => p.TryWait(It.IsAny<EventWaitHandle>(), _channelCloseTimeout)).Returns(WaitResult.Success);

            // Models a session with a finite timeout, so that the test fails instead of hanging when the wait for
            // the window adjust is not interrupted.
            SessionMock.Setup(p => p.WaitOnHandle(It.IsNotNull<WaitHandle>()))
                       .Callback<WaitHandle>(waitHandle =>
                       {
                           _ = _waitingForWindowAdjust.Set();
                           if (!waitHandle.WaitOne(WaitOnHandleTimeout))
                           {
                               throw new SshOperationTimeoutException("Session operation has timed out");
                           }
                       });
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelStub(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
            _channel.InitializeRemoteChannelInfo(_remoteChannelNumber, remoteWindowSize: 0, _remotePacketSize);
            _channel.SetIsOpen(true);

            _sendDataTimer = Stopwatch.StartNew();
            _sendData = Task.Run(() => _channel.SendData(new byte[] { 0x0a, 0x0d }));
            Assert.IsTrue(_waitingForWindowAdjust.WaitOne(WaitOnHandleTimeout));
        }

        protected override void Act()
        {
            SessionMock.Raise(
                s => s.ChannelCloseReceived += null,
                new MessageEventArgs<ChannelCloseMessage>(new ChannelCloseMessage(_localChannelNumber)));
        }

        [TestMethod]
        public void SendDataShouldThrowChannelClosedExceptionWithoutWaitingForTheTimeout()
        {
            var exception = Assert.ThrowsExactly<InvalidOperationException>(() => _sendData.GetAwaiter().GetResult());

            _sendDataTimer.Stop();
            Assert.AreEqual("The channel is closed.", exception.Message);
            Assert.IsLessThan(WaitOnHandleTimeout, _sendDataTimer.Elapsed);
        }

        [TestMethod]
        public void ChannelDataMessageShouldNeverBeSent()
        {
            _ = Assert.ThrowsExactly<InvalidOperationException>(() => _sendData.GetAwaiter().GetResult());

            SessionMock.Verify(p => p.SendMessage(It.IsAny<ChannelDataMessage>()), Times.Never);
        }

        [TestMethod]
        public void IsOpenShouldReturnFalse()
        {
            Assert.IsFalse(_channel.IsOpen);
        }
    }
}
