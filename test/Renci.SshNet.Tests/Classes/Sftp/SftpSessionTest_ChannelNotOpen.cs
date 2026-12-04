using System;
using System.Text;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Sftp;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes.Sftp
{
    /// <summary>
    /// What <see cref="SftpClient"/> calls on its SFTP session to size its requests with the channel fails, on a session
    /// that is not open (never connected, or disconnected without being disposed), as sending data on it does
    /// (<see cref="InvalidOperationException"/>, "The session is not open."), and on a disposed one with
    /// <see cref="ObjectDisposedException"/>: never with a <see cref="NullReferenceException"/> for the channel that it does
    /// not have.
    /// </summary>
    [TestClass]
    public class SftpSessionTest_ChannelNotOpen
    {
        private const uint ProtocolVersion = 3;

        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelSessionMock;
        private SftpSession _sftpSession;

        [TestInitialize]
        public void Setup()
        {
            _sessionMock = new Mock<ISession>();
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _channelSessionMock = new Mock<IChannelSession>();
            _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelSessionMock.Object);
            _channelSessionMock.Setup(p => p.SendSubsystemRequest("sftp")).Returns(true);
            _channelSessionMock.Setup(p => p.IsOpen).Returns(true);
            _channelSessionMock.Setup(p => p.LocalPacketSize).Returns(32768u);
            _channelSessionMock.Setup(p => p.RemotePacketSize).Returns(32768u);

            var sent = 0;
            _channelSessionMock.Setup(p => p.SendData(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>()))
                               .Callback(() =>
                               {
                                   // The version exchange and the request of the working directory of SftpSession.Connect().
                                   switch (++sent)
                                   {
                                       case 1:
                                           Receive(new SftpVersionResponseBuilder().WithVersion(ProtocolVersion).Build().GetBytes());
                                           break;
                                       case 2:
                                           Receive(new SftpNameResponseBuilder().WithProtocolVersion(ProtocolVersion)
                                                                                .WithResponseId(1)
                                                                                .WithEncoding(Encoding.UTF8)
                                                                                .WithFile("/ABC", SftpFileAttributesBuilder.Empty)
                                                                                .Build()
                                                                                .GetBytes());
                                           break;
                                       default:
                                           break;
                                   }
                               });

            _sftpSession = new SftpSession(_sessionMock.Object, 5000, Encoding.UTF8, new SftpResponseFactory());
        }

        [TestCleanup]
        public void Cleanup()
        {
            _sftpSession?.Dispose();
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void CalculateOptimalReadLength_SessionNotOpen_ThrowsTheExceptionOfASessionThatIsNotOpen(bool isDisconnected)
        {
            Disconnect(isDisconnected);

            var ex = Assert.ThrowsExactly<InvalidOperationException>(() => _sftpSession.CalculateOptimalReadLength(32768));

            Assert.AreEqual("The session is not open.", ex.Message);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void CalculateOptimalWriteLength_SessionNotOpen_ThrowsTheExceptionOfASessionThatIsNotOpen(bool isDisconnected)
        {
            Disconnect(isDisconnected);

            var ex = Assert.ThrowsExactly<InvalidOperationException>(() => _sftpSession.CalculateOptimalWriteLength(32768, new byte[4]));

            Assert.AreEqual("The session is not open.", ex.Message);
        }

        [TestMethod]
        public void CalculateOptimalReadLength_Disposed_ThrowsObjectDisposedException()
        {
            _sftpSession.Connect();
            _sftpSession.Dispose();

            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _sftpSession.CalculateOptimalReadLength(32768));
        }

        [TestMethod]
        public void CalculateOptimalWriteLength_Disposed_ThrowsObjectDisposedException()
        {
            _sftpSession.Connect();
            _sftpSession.Dispose();

            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _sftpSession.CalculateOptimalWriteLength(32768, new byte[4]));
        }

        [TestMethod]
        public void CalculateOptimalLengths_Open_UseThePacketSizesOfTheChannel()
        {
            _sftpSession.Connect();

            Assert.AreEqual(32768u - 13u, _sftpSession.CalculateOptimalReadLength(65536));
            Assert.AreEqual(32768u - 25u - 4u, _sftpSession.CalculateOptimalWriteLength(65536, new byte[4]));
        }

        // Connected and disconnected without being disposed, or never connected.
        private void Disconnect(bool isDisconnected)
        {
            if (isDisconnected)
            {
                _sftpSession.Connect();
                _sftpSession.Disconnect();
            }
        }

        private void Receive(byte[] data)
        {
            _channelSessionMock.Raise(p => p.DataReceived += null, new ChannelDataEventArgs(0, new ArraySegment<byte>(data)));
        }
    }
}
