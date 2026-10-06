using System;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// A channel request (such as the signal sent by <see cref="SshCommand.CancelAsync(bool, int)"/>) from another
    /// thread while the channel is being closed must not be sent after the SSH_MSG_CHANNEL_CLOSE message: the server
    /// may already have released the channel, and OpenSSH disconnects on a request for an unknown channel.
    /// </summary>
    [TestClass]
    public class ChannelSessionTest_Dispose_SessionIsConnectedAndChannelIsOpen_SendSignalRequestWhileWaitingForChannelClose : ChannelSessionTestBase
    {
        private ChannelSession _channel;
        private uint _localChannelNumber;
        private uint _localWindowSize;
        private uint _localPacketSize;
        private uint _remoteWindowSize;
        private uint _remotePacketSize;
        private uint _remoteChannelNumber;
        private TimeSpan _channelCloseTimeout;
        private SemaphoreSlim _sessionSemaphore;
        private bool _signalRequestCompleted;
        private Exception _signalRequestException;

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
            _sessionSemaphore = new SemaphoreSlim(1);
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
            SessionMock.InSequence(sequence).Setup(p => p.IsConnected).Returns(true);
            SessionMock.InSequence(sequence)
                       .Setup(p => p.TrySendMessage(It.Is<ChannelEofMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)))
                       .Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.IsConnected).Returns(true);
            SessionMock.InSequence(sequence)
                       .Setup(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)))
                       .Returns(true);
            SessionMock.InSequence(sequence).Setup(p => p.ConnectionInfo).Returns(ConnectionInfoMock.Object);
            ConnectionInfoMock.InSequence(sequence).Setup(p => p.ChannelCloseTimeout).Returns(_channelCloseTimeout);
            SessionMock.InSequence(sequence)
                       .Setup(p => p.TryWait(It.IsNotNull<WaitHandle>(), _channelCloseTimeout))
                       .Callback<WaitHandle, TimeSpan>(
                           (waitHandle, channelCloseTimeout) =>
                           {
                               // Our SSH_MSG_CHANNEL_CLOSE has been sent, and we wait for the one of the server:
                               // another thread sends a signal to the process of the channel at that moment.
                               var signalRequest = Task.Run(() => _channel.SendSignalRequest("KILL"));
                               try
                               {
                                   _signalRequestCompleted = signalRequest.Wait(TimeSpan.FromSeconds(5));
                               }
                               catch (AggregateException ex)
                               {
                                   _signalRequestCompleted = true;
                                   _signalRequestException = ex.InnerException;
                               }

                               SessionMock.Raise(
                                   s => s.ChannelCloseReceived += null,
                                   new MessageEventArgs<ChannelCloseMessage>(new ChannelCloseMessage(_localChannelNumber)));
                               waitHandle.WaitOne();
                           })
                       .Returns(WaitResult.Success);
            SessionMock.Setup(p => p.SendMessage(It.IsAny<ChannelRequestMessage>()));
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelSession(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
            _channel.Open();
        }

        protected override void Act()
        {
            _channel.Dispose();
        }

        [TestMethod]
        public void SendSignalRequestShouldHaveCompletedWithoutException()
        {
            Assert.IsTrue(_signalRequestCompleted);
            Assert.IsNull(_signalRequestException);
        }

        [TestMethod]
        public void ChannelRequestMessageShouldNeverBeSentAfterChannelCloseMessage()
        {
            SessionMock.Verify(p => p.SendMessage(It.IsAny<ChannelRequestMessage>()), Times.Never);
        }

        [TestMethod]
        public void ChannelCloseMessageShouldBeSentOnce()
        {
            SessionMock.Verify(p => p.TrySendMessage(It.Is<ChannelCloseMessage>(m => m.LocalChannelNumber == _remoteChannelNumber)), Times.Once);
        }

        [TestMethod]
        public void IsOpenShouldReturnFalse()
        {
            Assert.IsFalse(_channel.IsOpen);
        }
    }
}
