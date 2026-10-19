using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Connection;
using Renci.SshNet.Messages;
using Renci.SshNet.Messages.Authentication;
using Renci.SshNet.Messages.Connection;
using Renci.SshNet.Sftp;
using Renci.SshNet.Sftp.Responses;

namespace Renci.SshNet.Tests.Classes
{
    [TestClass]
    public class SftpClientTest_OpenOnSessionOf
    {
        private FakeSession _session;
        private SftpClient _owner;

        private void Connect(SubsystemAnswer answer)
        {
            var socketFactoryMock = new Mock<ISocketFactory>(MockBehavior.Strict);
            var serviceFactoryMock = new Mock<IServiceFactory>(MockBehavior.Strict);
            var connInfo = new PasswordConnectionInfo("host", "user", "pwd");
            _session = new FakeSession(connInfo);
            var concreteServiceFactory = new ServiceFactory();

            serviceFactoryMock.Setup(p => p.CreateSocketFactory()).Returns(socketFactoryMock.Object);
            serviceFactoryMock.Setup(p => p.CreateSession(It.IsAny<ConnectionInfo>(), socketFactoryMock.Object)).Returns(_session);
            serviceFactoryMock.Setup(p => p.CreateSftpResponseFactory()).Returns(concreteServiceFactory.CreateSftpResponseFactory);
            serviceFactoryMock
                .Setup(p => p.CreateSftpSession(_session, It.IsAny<int>(), It.IsAny<Encoding>(), It.IsAny<ISftpResponseFactory>()))
                .Returns(concreteServiceFactory.CreateSftpSession);

            _owner = new SftpClient(connInfo, false, serviceFactoryMock.Object);
            _owner.Connect();
            _session.Answer = answer;
        }

        [TestCleanup]
        public void Cleanup()
        {
            _owner?.Dispose();
        }

        [TestMethod]
        public void OpenOnSessionOf_OpensAChannelOnTheSameSession_AndDisposingItKeepsTheSession()
        {
            Connect(SubsystemAnswer.Start);
            int channelsBefore = _session.ChannelsOpened;

            var sftp = SftpClient.OpenOnSessionOf(_owner);
            Assert.IsTrue(sftp.IsConnected);
            Assert.AreEqual(channelsBefore + 1, _session.ChannelsOpened);

            sftp.Dispose();

            Assert.AreEqual(0, _session.DisposeCalls);
            Assert.AreEqual(0, _session.OnDisconnectingCalls);
            Assert.IsTrue(_owner.IsConnected);
        }

        [TestMethod]
        public async Task Dispose_WakesAnOperationWaitingForTheServer()
        {
            Connect(SubsystemAnswer.Start);
            var sftp = SftpClient.OpenOnSessionOf(_owner);

            // The fake server never answers the open request: the operation waits until the channel is closed.
            Task<SftpFileStream> openTask = sftp.OpenAsync("path", FileMode.Open, FileAccess.Read, CancellationToken.None);
            Assert.IsFalse(openTask.IsCompleted);

            sftp.Dispose();

            Task finished = await Task.WhenAny(openTask, Task.Delay(TimeSpan.FromSeconds(10)));
            Assert.AreSame(openTask, finished, "Disposing the client must wake the operation that waits for the server.");
            var ex = await Assert.ThrowsExactlyAsync<SshException>(() => openTask);
            Assert.AreEqual("Channel was closed.", ex.Message);
        }

        [TestMethod]
        public void OpenOnSessionOf_TheSharedClientCannotConnect()
        {
            Connect(SubsystemAnswer.Start);
            using var sftp = SftpClient.OpenOnSessionOf(_owner);

            Assert.ThrowsExactly<InvalidOperationException>(sftp.Connect);
        }

        [TestMethod]
        public void OpenOnSessionOf_ANotConnectedClient_Throws()
        {
            using var client = new SftpClient(new PasswordConnectionInfo("host", "user", "pwd"));

            Assert.ThrowsExactly<SshConnectionException>(() => SftpClient.OpenOnSessionOf(client));
            Assert.ThrowsExactly<ArgumentNullException>(() => SftpClient.OpenOnSessionOf(null));
        }

        [TestMethod]
        public void OpenOnSessionOf_SubsystemRejected_ThrowsSshSubsystemRequestRejectedException()
        {
            Connect(SubsystemAnswer.Reject);

            Assert.ThrowsExactly<SshSubsystemRequestRejectedException>(() => SftpClient.OpenOnSessionOf(_owner));
            Assert.AreEqual(0, _session.DisposeCalls);
        }

        [TestMethod]
        public void OpenOnSessionOf_ChannelClosedBeforeTheVersionExchange_ThrowsSshSubsystemRequestRejectedException()
        {
            Connect(SubsystemAnswer.CloseBeforeVersion);

            Assert.ThrowsExactly<SshSubsystemRequestRejectedException>(() => SftpClient.OpenOnSessionOf(_owner));
        }

        private enum SubsystemAnswer
        {
            Start,
            Reject,
            CloseBeforeVersion
        }

#pragma warning disable IDE0022 // Use block body for method
#pragma warning disable IDE0025 // Use block body for property
#pragma warning disable CS0067 // event is unused
        private sealed class FakeSession(ConnectionInfo connectionInfo) : ISession
        {
            private uint _nextChannel;

            public SubsystemAnswer Answer { get; set; } = SubsystemAnswer.Start;
            public int ChannelsOpened { get; private set; }
            public int DisposeCalls { get; private set; }
            public int OnDisconnectingCalls { get; private set; }

            public IConnectionInfo ConnectionInfo => connectionInfo;

            public event EventHandler<MessageEventArgs<ChannelCloseMessage>> ChannelCloseReceived;
            public event EventHandler<MessageEventArgs<ChannelDataMessage>> ChannelDataReceived;
            public event EventHandler<MessageEventArgs<ChannelEofMessage>> ChannelEofReceived;
            public event EventHandler<MessageEventArgs<ChannelExtendedDataMessage>> ChannelExtendedDataReceived;
            public event EventHandler<MessageEventArgs<ChannelFailureMessage>> ChannelFailureReceived;
            public event EventHandler<MessageEventArgs<ChannelOpenConfirmationMessage>> ChannelOpenConfirmationReceived;
            public event EventHandler<MessageEventArgs<ChannelOpenFailureMessage>> ChannelOpenFailureReceived;
            public event EventHandler<MessageEventArgs<ChannelOpenMessage>> ChannelOpenReceived;
            public event EventHandler<MessageEventArgs<ChannelRequestMessage>> ChannelRequestReceived;
            public event EventHandler<MessageEventArgs<ChannelSuccessMessage>> ChannelSuccessReceived;
            public event EventHandler<MessageEventArgs<ChannelWindowAdjustMessage>> ChannelWindowAdjustReceived;
            public event EventHandler<EventArgs> Disconnected;
            public event EventHandler<ExceptionEventArgs> ErrorOccured;
            public event EventHandler<SshIdentificationEventArgs> ServerIdentificationReceived;
            public event EventHandler<HostKeyEventArgs> HostKeyReceived;
            public event EventHandler<MessageEventArgs<RequestSuccessMessage>> RequestSuccessReceived;
            public event EventHandler<MessageEventArgs<RequestFailureMessage>> RequestFailureReceived;
            public event EventHandler<MessageEventArgs<BannerMessage>> UserAuthenticationBannerReceived;

            public void SendMessage(Message message)
            {
                uint channel = _nextChannel - 1;
                if (message is ChannelOpenMessage)
                {
                    ChannelOpenConfirmationReceived?.Invoke(this, new MessageEventArgs<ChannelOpenConfirmationMessage>(new ChannelOpenConfirmationMessage(channel, int.MaxValue, int.MaxValue, channel)));
                }
                else if (message is ChannelRequestMessage)
                {
                    if (Answer == SubsystemAnswer.Reject)
                    {
                        ChannelFailureReceived?.Invoke(this, new MessageEventArgs<ChannelFailureMessage>(new ChannelFailureMessage(channel)));
                    }
                    else
                    {
                        ChannelSuccessReceived?.Invoke(this, new MessageEventArgs<ChannelSuccessMessage>(new ChannelSuccessMessage(channel)));
                    }
                }
                else if (message is ChannelDataMessage dataMsg)
                {
                    if (dataMsg.Data[sizeof(uint)] == (byte)SftpMessageTypes.Init)
                    {
                        if (Answer == SubsystemAnswer.CloseBeforeVersion)
                        {
                            ChannelCloseReceived?.Invoke(this, new MessageEventArgs<ChannelCloseMessage>(new ChannelCloseMessage(channel)));
                            return;
                        }

                        ChannelDataReceived?.Invoke(this, new MessageEventArgs<ChannelDataMessage>(new ChannelDataMessage(channel, new SftpVersionResponse() { Version = 3 }.GetBytes())));
                    }
                    else if (dataMsg.Data[sizeof(uint)] == (byte)SftpMessageTypes.RealPath)
                    {
                        ChannelDataReceived?.Invoke(
                            this,
                            new MessageEventArgs<ChannelDataMessage>(
                                new ChannelDataMessage(channel,
                                    new SftpNameResponse(3, Encoding.UTF8)
                                    {
                                        ResponseId = 1,
                                        Files = [new("thepath", new SftpFileAttributes(default, default, default, default, default, default, default))]
                                    }.GetBytes())));
                    }
                }
            }

            public bool IsConnected => DisposeCalls == 0;

            public SemaphoreSlim SessionSemaphore { get; } = new(10);

            public IChannelSession CreateChannelSession()
            {
                ChannelsOpened++;
                return new ChannelSession(this, _nextChannel++, int.MaxValue, int.MaxValue);
            }

            public WaitHandle MessageListenerCompleted => throw new NotImplementedException();

            public ILoggerFactory SessionLoggerFactory => NullLoggerFactory.Instance;

            public void Connect()
            {
            }

            public Task ConnectAsync(CancellationToken cancellationToken) => throw new NotImplementedException();

            public IChannelDirectTcpip CreateChannelDirectTcpip() => throw new NotImplementedException();

            public IChannelForwardedTcpip CreateChannelForwardedTcpip(uint remoteChannelNumber, uint remoteWindowSize, uint remoteChannelDataPacketSize)
                => throw new NotImplementedException();

            public void Dispose() => DisposeCalls++;

            public void OnDisconnecting() => OnDisconnectingCalls++;

            public void Disconnect() => throw new NotImplementedException();

            public void RegisterMessage(string messageName) => throw new NotImplementedException();

            public bool TrySendMessage(Message message)
            {
                SendMessage(message);
                return true;
            }

            public WaitResult TryWait(WaitHandle waitHandle, TimeSpan timeout, out Exception exception)
            {
                exception = null;
                return WaitResult.Success;
            }

            public WaitResult TryWait(WaitHandle waitHandle, TimeSpan timeout) => WaitResult.Success;

            public void UnRegisterMessage(string messageName) => throw new NotImplementedException();

            public void WaitOnHandle(WaitHandle waitHandle)
            {
            }

            public void WaitOnHandle(WaitHandle waitHandle, TimeSpan timeout)
            {
            }
        }
    }
}
