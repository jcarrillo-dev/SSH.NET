using System;
using System.Collections.Generic;
using System.Reflection;
using System.Text;
using System.Threading;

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
    /// What <see cref="SftpClient"/> calls on its SFTP session while another thread disposes it (the read and the upload of
    /// a file size their requests with the channel) fails as on a disposed session, not with a
    /// <see cref="NullReferenceException"/> for the channel that the disposal took away; and the version of the server that
    /// arrives while the session is disposed is not reported as an error of the session.
    /// </summary>
    [TestClass]
    public class SftpSessionTest_DisposeInProgress
    {
        private const uint ProtocolVersion = 3;

        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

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
        }

        [TestCleanup]
        public void Cleanup()
        {
            _sftpSession?.Dispose();
        }

        [TestMethod]
        public void CalculateOptimalReadLength_WhileTheDisposalClosesTheChannel_ThrowsObjectDisposedException()
        {
            Connect(new SftpResponseFactory());

            WhileTheDisposalClosesTheChannel(() =>
            {
                _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _sftpSession.CalculateOptimalReadLength(32768));
            });
        }

        [TestMethod]
        public void CalculateOptimalWriteLength_WhileTheDisposalClosesTheChannel_ThrowsObjectDisposedException()
        {
            Connect(new SftpResponseFactory());

            WhileTheDisposalClosesTheChannel(() =>
            {
                _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _sftpSession.CalculateOptimalWriteLength(32768, new byte[4]));
            });
        }

        [TestMethod]
        public void VersionResponse_ArrivesWhileTheSessionIsDisposed_IsNotAnError()
        {
            // The answer of the server to the version request is read while another thread disposes the session: here,
            // the disposal happens when the answer is created, on the thread that reads it.
            var errors = new List<Exception>();
            var factory = new DisposingFactory(() => _sftpSession.Dispose());

            _sftpSession = new SftpSession(_sessionMock.Object, 5000, Encoding.UTF8, factory);
            _sftpSession.ErrorOccurred += (sender, e) =>
            {
                lock (errors)
                {
                    errors.Add(e.Exception);
                }
            };
            ServeTheConnection();

            _ = Assert.ThrowsExactly<ObjectDisposedException>(_sftpSession.Connect);

            Assert.IsTrue(factory.HasDisposed, "The answer of the version was not read.");
            lock (errors)
            {
                Assert.IsEmpty(errors, $"The session raised an error for the version that arrived while it was disposed: {string.Join("; ", errors)}");
            }
        }

        [TestMethod]
        public void VersionResponse_ArrivesWhenItsHandleWasDisposed_IsNotAnError()
        {
            // The disposal, on another thread, disposed the handle that the version sets, right after the thread that reads
            // the answer read it.
            var errors = new List<Exception>();
            var factory = new DisposingFactory(() => ((EventWaitHandle)typeof(SftpSession).GetField("_sftpVersionConfirmed", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(_sftpSession)).Dispose());

            _sftpSession = new SftpSession(_sessionMock.Object, 5000, Encoding.UTF8, factory);
            _sftpSession.ErrorOccurred += (sender, e) =>
            {
                lock (errors)
                {
                    errors.Add(e.Exception);
                }
            };
            ServeTheConnection();

            _ = Assert.ThrowsExactly<ObjectDisposedException>(_sftpSession.Connect);

            Assert.IsTrue(factory.HasDisposed, "The answer of the version was not read.");
            lock (errors)
            {
                Assert.IsEmpty(errors, $"The session raised an error for the version whose handle was disposed: {string.Join("; ", errors)}");
            }
        }

        private void Connect(ISftpResponseFactory factory)
        {
            _sftpSession = new SftpSession(_sessionMock.Object, 5000, Encoding.UTF8, factory);
            ServeTheConnection();
            _sftpSession.Connect();
        }

        // The version exchange and the request of the working directory of SftpSession.Connect().
        private void ServeTheConnection()
        {
            var sent = 0;
            _channelSessionMock.Setup(p => p.SendData(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>()))
                               .Callback(() =>
                               {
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
        }

        private void Receive(byte[] data)
        {
            _channelSessionMock.Raise(p => p.DataReceived += null, new ChannelDataEventArgs(0, new ArraySegment<byte>(data)));
        }

        // Disposes the session on another thread and runs the check while that disposal is closing the channel (closing it
        // waits for the server, without a limit when the close timeout is infinite).
        private void WhileTheDisposalClosesTheChannel(Action check)
        {
            using var closing = new ManualResetEventSlim();
            using var releaseClose = new ManualResetEventSlim();
            _channelSessionMock.Setup(p => p.Dispose()).Callback(() =>
            {
                closing.Set();
                _ = releaseClose.Wait(Bound);
            });

            Exception disposalFailure = null;
            var disposal = new Thread(() =>
            {
                try
                {
                    _sftpSession.Dispose();
                }
                catch (Exception ex)
                {
                    disposalFailure = ex;
                }
            });
            disposal.Start();

            try
            {
                Assert.IsTrue(closing.Wait(Bound), "The disposal did not reach the close of the channel.");
                check();
            }
            finally
            {
                releaseClose.Set();
                Assert.IsTrue(disposal.Join(Bound), "The disposal did not end.");
            }

            Assert.IsNull(disposalFailure, $"The disposal failed: {disposalFailure}");
        }

        // The factory of the session, which disposes the session when it creates the answer of the version.
        private sealed class DisposingFactory(Action dispose) : ISftpResponseFactory
        {
            private readonly SftpResponseFactory _factory = new SftpResponseFactory();

            public bool HasDisposed { get; private set; }

            public SftpMessage Create(uint protocolVersion, byte messageType, Encoding encoding)
            {
                if (messageType == (byte)SftpMessageTypes.Version && !HasDisposed)
                {
                    HasDisposed = true;
                    dispose();
                }

                return _factory.Create(protocolVersion, messageType, encoding);
            }
        }
    }
}
