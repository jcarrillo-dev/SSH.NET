using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Common;
using Renci.SshNet.Connection;
using Renci.SshNet.Sftp;
using Renci.SshNet.Sftp.Requests;
using Renci.SshNet.Sftp.Responses;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The answers to the write requests of an upload: the upload waits for all of them before closing the file, reports a
    /// failure of any of them, closes the file also when it fails, and an answer that arrives after the upload failed does
    /// not raise an error in the session.
    /// </summary>
    [TestClass]
    public class SftpClientTest_UploadFile_Responses
    {
        private static readonly byte[] Handle = "file"u8.ToArray();

        private readonly List<Action<SftpStatusResponse>> _pending = [];
        private Mock<ISftpSession> _sftpSessionMock;
        private SftpClient _client;
        private int _closes;

        [TestInitialize]
        public void Setup()
        {
            var sessionMock = new Mock<ISession>();
            var socketFactoryMock = new Mock<ISocketFactory>();
            var serviceFactoryMock = new Mock<IServiceFactory>();
            _sftpSessionMock = new Mock<ISftpSession>();
            var connectionInfo = new PasswordConnectionInfo("host", "user", "pwd");

            serviceFactoryMock.Setup(p => p.CreateSocketFactory()).Returns(socketFactoryMock.Object);
            serviceFactoryMock.Setup(p => p.CreateSession(It.IsAny<ConnectionInfo>(), socketFactoryMock.Object)).Returns(sessionMock.Object);
            serviceFactoryMock.Setup(p => p.CreateSftpResponseFactory()).Returns(new Mock<ISftpResponseFactory>().Object);
            serviceFactoryMock
                .Setup(p => p.CreateSftpSession(sessionMock.Object, It.IsAny<int>(), It.IsAny<Encoding>(), It.IsAny<ISftpResponseFactory>()))
                .Returns(_sftpSessionMock.Object);

            _sftpSessionMock.Setup(p => p.IsOpen).Returns(true);
            _sftpSessionMock.Setup(p => p.GetCanonicalPath(It.IsAny<string>())).Returns<string>(path => "/home/user/" + path);
            _sftpSessionMock.Setup(p => p.RequestOpen(It.IsAny<string>(), It.IsAny<Flags>())).Returns(Handle);
            _sftpSessionMock.Setup(p => p.CalculateOptimalWriteLength(It.IsAny<uint>(), Handle)).Returns(4);
            _sftpSessionMock.Setup(p => p.RequestClose(Handle)).Callback(() => _closes++);

            // The answers are given by the tests, when they want.
            _sftpSessionMock.Setup(p => p.RequestWrite(It.IsAny<SftpWriteRequestBuffer>(), It.IsAny<Action<SftpStatusResponse>>()))
                .Callback<SftpWriteRequestBuffer, Action<SftpStatusResponse>>((_, writeCompleted) => _pending.Add(writeCompleted));

            _client = new SftpClient(connectionInfo, false, serviceFactoryMock.Object);
            _client.Connect();
        }

        [TestCleanup]
        public void Cleanup()
        {
            _client.Dispose();
        }

        [TestMethod]
        public void UploadFile_TheInputFails_ClosesTheFile()
        {
            _ = Assert.ThrowsExactly<IOException>(() => _client.UploadFile(new FailingStream(4), "file"));

            Assert.AreEqual(1, _closes, "The file was left open on the server.");
        }

        [TestMethod]
        public void UploadFile_AWriteFails_ReportsItAndClosesTheFile()
        {
            // The server answers while the upload waits: the first write failed.
            WhileTheUploadWaits(() =>
            {
                Answer(0, StatusCode.Failure);
                Answer(1, StatusCode.Ok);
            });

            _ = Assert.ThrowsExactly<SftpException>(() => _client.UploadFile(new MemoryStream(new byte[8]), "file"));

            Assert.AreEqual(1, _closes, "The file was left open on the server.");
        }

        // The first write is answered at once and the last one while the upload waits, with a failure: the upload waits for
        // that answer and reports it, also with an earlier answer that brought the writes in flight to zero.
        [TestMethod]
        public void UploadFile_TheLastWriteFailsAfterAnEarlierOneWasAnswered_ReportsIt()
        {
            _sftpSessionMock.Setup(p => p.RequestWrite(It.IsAny<SftpWriteRequestBuffer>(), It.IsAny<Action<SftpStatusResponse>>()))
                .Callback<SftpWriteRequestBuffer, Action<SftpStatusResponse>>((_, writeCompleted) =>
                {
                    _pending.Add(writeCompleted);

                    if (_pending.Count == 1)
                    {
                        Answer(0, StatusCode.Ok);
                    }
                });
            WhileTheUploadWaits(() => Answer(1, StatusCode.Failure));

            _ = Assert.ThrowsExactly<SftpException>(() => _client.UploadFile(new MemoryStream(new byte[8]), "file"));
        }

        [TestMethod]
        public void UploadFile_AnAnswerArrivesAfterTheUploadGaveUpWaiting_DoesNotThrow()
        {
            // The wait for the answers times out, as the real one does after the operation timeout.
            _sftpSessionMock.Setup(p => p.WaitOnHandle(It.IsAny<WaitHandle>(), It.IsAny<int>()))
                .Throws(new SshOperationTimeoutException("Operation has timed out."));

            _ = Assert.ThrowsExactly<SshOperationTimeoutException>(() => _client.UploadFile(new MemoryStream(new byte[4]), "file"));

            // The write is answered now, when nobody waits for it anymore: setting the handle of the upload, which was
            // disposed, would raise an ObjectDisposedException on the thread of the answers.
            Assert.HasCount(1, _pending);
            Answer(0, StatusCode.Ok);
        }

        // As the real wait does: it returns at once if the handle is already set; otherwise the server answers meanwhile.
        private void WhileTheUploadWaits(Action answers)
        {
            _sftpSessionMock.Setup(p => p.WaitOnHandle(It.IsAny<WaitHandle>(), It.IsAny<int>()))
                .Callback<WaitHandle, int>((handle, _) =>
                {
                    if (!handle.WaitOne(0))
                    {
                        answers();
                    }
                });
        }

        private void Answer(int index, StatusCode statusCode)
        {
            _pending[index](new SftpStatusResponse(3) { StatusCode = statusCode });
        }

        // A stream that gives some bytes, and then fails.
        private sealed class FailingStream(int length) : MemoryStream(new byte[length])
        {
            public override int Read(byte[] buffer, int offset, int count)
            {
                var read = base.Read(buffer, offset, count);

                if (read == 0)
                {
                    throw new IOException("The local file could not be read.");
                }

                return read;
            }
        }
    }
}
