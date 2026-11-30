using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A <see cref="ShellStream"/> that two threads dispose at the same time (the channel closes, or the connection is lost,
    /// while its owner disposes it): the second call does not return while the bytes written and never sent are still
    /// in the write buffer, because the first one has not cleared them yet.
    /// </summary>
    [TestClass]
    public class ShellStreamTest_DisposeFromTwoThreads
    {
        // Long enough for a second dispose that does not wait for the clearing to return; one that waits never does.
        private static readonly TimeSpan NotExpected = TimeSpan.FromMilliseconds(500);

        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        private readonly Encoding _encoding = Encoding.UTF8;
        private Mock<ISession> _sessionMock;
        private Mock<IConnectionInfo> _connectionInfoMock;
        private Mock<IChannelSession> _channelSessionMock;

        [TestInitialize]
        public void Setup()
        {
            _sessionMock = new Mock<ISession>(MockBehavior.Strict);
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _connectionInfoMock = new Mock<IConnectionInfo>(MockBehavior.Strict);
            _channelSessionMock = new Mock<IChannelSession>(MockBehavior.Strict);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void SecondDispose_WhileTheFirstHasNotClearedTheWriteBuffer_ReturnsWithItCleared(bool andClear)
        {
            var shellStream = CreateShellStream();
            _channelSessionMock.Setup(p => p.Dispose());
            var secret = _encoding.GetBytes("s3cr3t-password");
            shellStream.Write(secret, 0, secret.Length);

            // The first dispose has marked the stream as disposed and waits for the write buffer, which this test holds:
            // it stands for a first dispose that the scheduler stopped right there.
            var writeLock = (Lock)typeof(ShellStream).GetField("_writeLock", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(shellStream);
            writeLock.Enter();
            Thread first = null;
            Thread second = null;
            Exception failure = null;
            bool? isClearWhenTheSecondReturned = null;
            using var secondReturned = new ManualResetEventSlim();

            try
            {
                first = new Thread(() => Run(shellStream.Dispose));
                first.Start();
                Assert.IsTrue(SpinWait.SpinUntil(() => IsDisposed(shellStream), Bound), "The first dispose did not mark the stream as disposed.");

                second = new Thread(() =>
                {
                    Run(andClear ? shellStream.DisposeAndClear : shellStream.Dispose);
                    isClearWhenTheSecondReturned = IsWriteBufferClear(shellStream);
                    secondReturned.Set();
                });
                second.Start();

                // A second dispose that does not wait returns now, with the bytes still in the buffer.
                _ = secondReturned.Wait(NotExpected);
            }
            finally
            {
                writeLock.Exit();
            }

            Assert.IsTrue(first.Join(Bound), "The first dispose did not end.");
            Assert.IsTrue(second.Join(Bound), "The second dispose did not end.");
            Assert.IsNull(failure, $"A dispose failed: {failure}");
            Assert.IsTrue(isClearWhenTheSecondReturned, "The second dispose returned while the written bytes were still in the write buffer.");

            void Run(Action dispose)
            {
                try
                {
                    dispose();
                }
                catch (Exception ex)
                {
                    failure = ex;
                }
            }
        }

        private static bool IsDisposed(ShellStream shellStream)
        {
            return (bool)typeof(ShellStream).GetField("_disposed", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(shellStream);
        }

        private static bool IsWriteBufferClear(ShellStream shellStream)
        {
            var writeBuffer = (System.Net.ArrayBuffer)typeof(ShellStream).GetField("_writeBuffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(shellStream);
            return writeBuffer.ActiveLength == 0 && writeBuffer.DangerousGetUnderlyingBuffer().All(b => b == 0);
        }

        private ShellStream CreateShellStream()
        {
            var terminalModes = new Dictionary<TerminalModes, uint>();
            _sessionMock.Setup(p => p.ConnectionInfo).Returns(_connectionInfoMock.Object);
            _connectionInfoMock.Setup(p => p.Encoding).Returns(_encoding);
            _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelSessionMock.Object);
            _channelSessionMock.Setup(p => p.Open());
            _channelSessionMock.Setup(p => p.SendPseudoTerminalRequest("xterm", 80, 24, 0, 0, terminalModes)).Returns(true);
            _channelSessionMock.Setup(p => p.SendShellRequest()).Returns(true);

            return new ShellStream(_sessionMock.Object, "xterm", 80, 24, 0, 0, terminalModes, bufferSize: 256);
        }
    }
}
