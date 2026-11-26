using System;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A subsystem session that another thread disposes while an operation uses it: the operation fails with
    /// <see cref="ObjectDisposedException"/> (or the error of the channel), never with a <see cref="NullReferenceException"/>
    /// or an <see cref="ArgumentNullException"/> for a wait handle that the disposal took away, which would hide its cause.
    /// </summary>
    [TestClass]
    public class SubsystemSessionTest_DisposedDuringAnOperation
    {
        private const string SubsystemName = "sftp";

        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelMock;
        private SubsystemSessionStub _subsystemSession;

        [TestInitialize]
        public void Setup()
        {
            _sessionMock = new Mock<ISession>();
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _channelMock = new Mock<IChannelSession>();
            _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelMock.Object);
            _channelMock.Setup(p => p.SendSubsystemRequest(SubsystemName)).Returns(true);

            _subsystemSession = new SubsystemSessionStub(_sessionMock.Object, SubsystemName, Timeout.Infinite);
            _subsystemSession.Connect();
        }

        [TestMethod]
        public void SendData_DisposedAfterTheChannelWasFoundOpen_DoesNotThrowNullReferenceException()
        {
            // The channel is found open, and the session is disposed right then, before the data is sent.
            var isFirst = true;
            _channelMock.Setup(p => p.IsOpen).Returns(() =>
            {
                if (isFirst)
                {
                    isFirst = false;
                    _subsystemSession.Dispose();
                }

                return true;
            });

            try
            {
                _subsystemSession.SendData([1, 2, 3]);
            }
            catch (Exception ex) when (ex is not NullReferenceException)
            {
                // The data could not be sent: fine, as long as the cause is not hidden.
            }
        }

        [TestMethod]
        public void WaitOnHandle_AfterDispose_ThrowsObjectDisposedException()
        {
            _subsystemSession.Dispose();

            using (var handle = new ManualResetEvent(initialState: false))
            {
                _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _subsystemSession.WaitOnHandle(handle, 1000));
            }
        }

        [TestMethod]
        public void CreateWaitHandleArray_AfterDispose_ThrowsObjectDisposedException()
        {
            _subsystemSession.Dispose();

            using (var handle1 = new ManualResetEvent(initialState: false))
            using (var handle2 = new ManualResetEvent(initialState: false))
            {
                _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _subsystemSession.CreateWaitHandleArray(handle1, handle2));
            }
        }

        [TestMethod]
        public async Task WaitOnHandleAsync_AfterDispose_ThrowsObjectDisposedException()
        {
            _subsystemSession.Dispose();

            _ = await Assert.ThrowsExactlyAsync<ObjectDisposedException>(() => _subsystemSession.WaitOnHandleAsync(new TaskCompletionSource<object>(), 1000, CancellationToken.None));
        }
    }
}
