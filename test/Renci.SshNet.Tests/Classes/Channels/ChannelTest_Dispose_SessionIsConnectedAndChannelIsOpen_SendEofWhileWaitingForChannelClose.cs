using System;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// A SSH_MSG_CHANNEL_EOF message sent from another thread while the channel is being closed must not be sent
    /// after the SSH_MSG_CHANNEL_CLOSE message, even when that thread checked that the channel was open before
    /// the channel was marked closed.
    /// </summary>
    [TestClass]
    public class ChannelTest_Dispose_SessionIsConnectedAndChannelIsOpen_SendEofWhileWaitingForChannelClose : ChannelTestBase
    {
        private uint _localChannelNumber;
        private uint _localWindowSize;
        private uint _localPacketSize;
        private uint _remoteChannelNumber;
        private uint _remoteWindowSize;
        private uint _remotePacketSize;
        private TimeSpan _channelCloseTimeout;
        private ChannelStub _channel;
        private Task _sendEof;

        protected override void SetupData()
        {
            var random = new Random();

            _localChannelNumber = (uint)random.Next(0, int.MaxValue);
            _localWindowSize = (uint)random.Next(0, int.MaxValue);
            _localPacketSize = (uint)random.Next(0, int.MaxValue);
            _remoteChannelNumber = (uint)random.Next(0, int.MaxValue);
            _remoteWindowSize = (uint)random.Next(1000, int.MaxValue);
            _remotePacketSize = (uint)random.Next(1000, int.MaxValue);
            _channelCloseTimeout = TimeSpan.FromSeconds(random.Next(10, 20));
        }

        protected override void SetupMocks()
        {
            var sequence = new MockSequence();

            SessionMock.InSequence(sequence).Setup(p => p.IsConnected).Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.TrySendMessage(It.Is<ChannelEofMessage>(c => c.LocalChannelNumber == _remoteChannelNumber))).Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.IsConnected).Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(c => c.LocalChannelNumber == _remoteChannelNumber))).Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.ConnectionInfo).Returns(ConnectionInfoMock.Object);
            ConnectionInfoMock.InSequence(sequence).Setup(p => p.ChannelCloseTimeout).Returns(_channelCloseTimeout);
            SessionMock.InSequence(sequence)
                       .Setup(p => p.TryWait(It.IsAny<EventWaitHandle>(), _channelCloseTimeout))
                       .Callback<WaitHandle, TimeSpan>((waitHandle, channelCloseTimeout) =>
                       {
                           // Our SSH_MSG_CHANNEL_CLOSE has been sent, and we wait for the one of the server:
                           // another thread sends SSH_MSG_CHANNEL_EOF at that moment, and waits for Close to
                           // complete.
                           _sendEof = Task.Run(_channel.SendEof);
                           Thread.Sleep(100);

                           SessionMock.Raise(
                               s => s.ChannelCloseReceived += null,
                               new MessageEventArgs<ChannelCloseMessage>(new ChannelCloseMessage(_localChannelNumber)));
                           waitHandle.WaitOne();
                       })
                       .Returns(WaitResult.Success);
            SessionMock.Setup(p => p.SendMessage(It.IsAny<ChannelEofMessage>()));
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelStub(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
            _channel.InitializeRemoteChannelInfo(_remoteChannelNumber, _remoteWindowSize, _remotePacketSize);
            _channel.SetIsOpen(true);
        }

        protected override void Act()
        {
            _channel.Dispose();
        }

        [TestMethod]
        public void SendEofShouldHaveThrownChannelClosedException()
        {
            Assert.IsTrue(((IAsyncResult)_sendEof).AsyncWaitHandle.WaitOne(TimeSpan.FromSeconds(5)));
            var exception = Assert.ThrowsExactly<InvalidOperationException>(() => _sendEof.GetAwaiter().GetResult());
            Assert.AreEqual("The channel is closed.", exception.Message);
        }

        [TestMethod]
        public void ChannelEofMessageShouldNeverBeSentAfterChannelCloseMessage()
        {
            _ = Assert.ThrowsExactly<InvalidOperationException>(() => _sendEof.GetAwaiter().GetResult());

            SessionMock.Verify(p => p.SendMessage(It.IsAny<ChannelEofMessage>()), Times.Never);
        }

        [TestMethod]
        public void IsOpenShouldReturnFalse()
        {
            Assert.IsFalse(_channel.IsOpen);
        }
    }
}
