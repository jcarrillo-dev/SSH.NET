using System;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

#if NETFRAMEWORK
using Renci.SshNet.Common;
#endif
using Renci.SshNet.Messages;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Channels
{
    [TestClass]
    public class ChannelTest_OnSessionChannelExtendedDataReceived_ClearsTheData : ChannelTestBase
    {
        private uint _localChannelNumber;
        private ChannelStub _channel;
        private byte[] _secret;
        private byte[] _messageData;
        private byte[] _dataSeenByTheHandler;

        protected override void SetupData()
        {
            _localChannelNumber = 7;
            _secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-written-to-stderr");
            _messageData = (byte[])_secret.Clone();
        }

        protected override void SetupMocks()
        {
            _ = SessionMock.Setup(p => p.SendMessage(It.IsAny<Message>()));
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelStub(SessionMock.Object, _localChannelNumber, 100000, 1000);
            _channel.ExtendedDataReceived += (sender, args) => _dataSeenByTheHandler = args.Data.ToArray();
        }

        protected override void Act()
        {
            SessionMock.Raise(s => s.ChannelExtendedDataReceived += null,
                               new MessageEventArgs<ChannelExtendedDataMessage>(new ChannelExtendedDataMessage(_localChannelNumber, 1, _messageData)));
        }

        [TestMethod]
        public void TheHandlerShouldHaveSeenTheData()
        {
            CollectionAssert.AreEqual(_secret, _dataSeenByTheHandler);
        }

        [TestMethod]
        public void TheCopyOfTheMessageShouldBeClearedAfterTheHandlers()
        {
            Assert.IsTrue(_messageData.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The array of the message still holds the data after it was delivered.");
        }
    }

    [TestClass]
    public class ChannelTest_OnSessionChannelExtendedDataReceived_OtherChannel_KeepsTheData : ChannelTestBase
    {
        private ChannelStub _channel;
        private byte[] _messageData;

        protected override void SetupData()
        {
            _messageData = System.Text.Encoding.ASCII.GetBytes("s3cr3t-written-to-stderr");
        }

        protected override void SetupMocks()
        {
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelStub(SessionMock.Object, 7, 100000, 1000);
        }

        protected override void Act()
        {
            // Every channel of the session sees the message: only the one it is for may clear it, after delivering it.
            SessionMock.Raise(s => s.ChannelExtendedDataReceived += null,
                               new MessageEventArgs<ChannelExtendedDataMessage>(new ChannelExtendedDataMessage(8, 1, _messageData)));
        }

        [TestMethod]
        public void TheDataShouldBeLeftForTheChannelItIsFor()
        {
            Assert.IsNotNull(_channel);
            CollectionAssert.AreEqual(System.Text.Encoding.ASCII.GetBytes("s3cr3t-written-to-stderr"), _messageData);
        }
    }
}
