using System;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes.Common
{
    /// <summary>
    /// Disposing the input stream of a command sends SSH_MSG_CHANNEL_EOF when the channel is open. When another thread
    /// closes the channel after that check (for example by disposing the command), the channel no longer sends the
    /// message and throws: disposing the stream must not throw then.
    /// </summary>
    [TestClass]
    public class ChannelInputStreamTest_Dispose_ChannelClosedAfterIsOpenCheck
    {
        private Mock<IChannelSession> _channelSessionMock;
        private ChannelInputStream _channelInputStream;
        private Exception _actualException;

        [TestInitialize]
        public void Setup()
        {
            Arrange();
            Act();
        }

        private void Arrange()
        {
            _channelSessionMock = new Mock<IChannelSession>(MockBehavior.Strict);

            var sequence = new MockSequence();
            _ = _channelSessionMock.InSequence(sequence).Setup(p => p.SendData(It.IsAny<byte[]>(), 0, 1));
            _ = _channelSessionMock.InSequence(sequence).Setup(p => p.IsOpen).Returns(true);
            _ = _channelSessionMock.InSequence(sequence).Setup(p => p.SendEof()).Throws(new InvalidOperationException("The channel is closed."));

            _channelInputStream = new ChannelInputStream(_channelSessionMock.Object);
            _channelInputStream.Write(new byte[] { 0x0a }, 0, 1);
        }

        private void Act()
        {
            try
            {
                _channelInputStream.Dispose();
            }
            catch (Exception ex)
            {
                _actualException = ex;
            }
        }

        [TestMethod]
        public void DisposeShouldNotThrow()
        {
            Assert.IsNull(_actualException);
        }

        [TestMethod]
        public void SendEofShouldHaveBeenInvokedOnce()
        {
            _channelSessionMock.Verify(p => p.SendEof(), Times.Once);
        }

        [TestMethod]
        public void WriteShouldThrowObjectDisposedException()
        {
            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _channelInputStream.Write(new byte[] { 0x0a }, 0, 1));
        }
    }
}
