using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The write buffer of <see cref="ShellStream"/> with a flush that is still sending: what other writers add meanwhile is
    /// neither lost nor sent twice, a second flush waits for the first, and a dispose clears what was not sent before it
    /// waits for the channel to close; the read buffer is cleared also when closing the channel fails.
    /// </summary>
    [TestClass]
    public class ShellStreamTest_FlushAndDispose : TestBase
    {
        // Long enough for a flush that is not serialized to reach the channel; a serialized one never does.
        private static readonly TimeSpan NotExpected = TimeSpan.FromMilliseconds(500);

        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        private readonly Encoding _encoding = Encoding.UTF8;
        private Mock<ISession> _sessionMock;
        private Mock<IConnectionInfo> _connectionInfoMock;
        private Mock<IChannelSession> _channelSessionMock;

        protected override void OnInit()
        {
            base.OnInit();

            _sessionMock = new Mock<ISession>(MockBehavior.Strict);
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _connectionInfoMock = new Mock<IConnectionInfo>(MockBehavior.Strict);
            _channelSessionMock = new Mock<IChannelSession>(MockBehavior.Strict);
        }

        [TestMethod]
        public void Write_WhileAFlushIsSending_TheBytesAreSentByTheNextFlush()
        {
            var shellStream = CreateShellStream();
            var sent = new List<string>();
            var first = _encoding.GetBytes("first");
            var second = _encoding.GetBytes("second");
            _channelSessionMock.Setup(p => p.SendData(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>()))
                .Callback<byte[], int, int>((data, offset, count) =>
                {
                    sent.Add(_encoding.GetString(data, offset, count));

                    if (sent.Count == 1)
                    {
                        // Another writer while the first flush is sending.
                        shellStream.Write(second, 0, second.Length);
                    }
                });

            shellStream.Write(first, 0, first.Length);
            shellStream.Flush();
            shellStream.Flush();

            CollectionAssert.AreEqual(new[] { "first", "second" }, sent, "What was written while a flush was sending was lost or sent twice.");
            Assert.IsTrue(IsWriteBufferClear(shellStream), "The sent bytes are still in the write buffer.");
        }

        [TestMethod]
        public void Flush_WhileAnotherFlushIsSending_WaitsForItAndSendsOnlyItsOwnBytes()
        {
            var shellStream = CreateShellStream();
            var sent = new List<string>();
            var sending = 0;
            var overlaps = 0;
            using var firstSending = new ManualResetEventSlim();
            using var releaseFirst = new ManualResetEventSlim();
            using var secondReachedTheChannel = new ManualResetEventSlim();
            _channelSessionMock.Setup(p => p.SendData(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>()))
                .Callback<byte[], int, int>((data, offset, count) =>
                {
                    if (Interlocked.Increment(ref sending) > 1)
                    {
                        _ = Interlocked.Increment(ref overlaps);
                    }

                    lock (sent)
                    {
                        sent.Add(_encoding.GetString(data, offset, count));
                    }

                    if (!firstSending.IsSet)
                    {
                        firstSending.Set();
                        Assert.IsTrue(releaseFirst.Wait(Bound), "The first flush was not released.");
                    }
                    else
                    {
                        secondReachedTheChannel.Set();
                    }

                    _ = Interlocked.Decrement(ref sending);
                });

            var first = _encoding.GetBytes("first");
            shellStream.Write(first, 0, first.Length);
            var firstFlush = Task.Run(shellStream.Flush);
            Assert.IsTrue(firstSending.Wait(Bound), "The first flush did not reach the channel.");

            var second = _encoding.GetBytes("second");
            shellStream.Write(second, 0, second.Length);
            var secondFlush = Task.Run(shellStream.Flush);

            // A second flush that does not wait reaches the channel at once, with the bytes of both.
            var isSentMeanwhile = secondReachedTheChannel.Wait(NotExpected);
            releaseFirst.Set();
            Assert.IsTrue(Task.WaitAll([firstFlush, secondFlush], Bound), "The flushes did not end.");

            Assert.IsFalse(isSentMeanwhile, "A second flush sent while the first one was still sending.");
            Assert.AreEqual(0, overlaps, "Two flushes were sending at once.");
            CollectionAssert.AreEqual(new[] { "first", "second" }, sent, "The bytes were lost or sent twice.");
            Assert.IsTrue(IsWriteBufferClear(shellStream), "The sent bytes are still in the write buffer.");
        }

        [TestMethod]
        public void Dispose_WhileTheChannelIsClosing_HasAlreadyClearedTheBytesWrittenButNotFlushed()
        {
            var shellStream = CreateShellStream();
            using var closing = new ManualResetEventSlim();
            using var releaseClose = new ManualResetEventSlim();
            _channelSessionMock.Setup(p => p.Dispose()).Callback(() =>
            {
                // Closing the channel waits for the server, without a limit when ChannelCloseTimeout is infinite.
                closing.Set();
                Assert.IsTrue(releaseClose.Wait(Bound), "The close of the channel was not released.");
            });
            var secret = _encoding.GetBytes("s3cr3t-password");
            shellStream.Write(secret, 0, secret.Length);

            var dispose = Task.Run(shellStream.Dispose);
            Assert.IsTrue(closing.Wait(Bound), "Dispose did not close the channel.");

            var isClearWhileClosing = IsWriteBufferClear(shellStream);
            releaseClose.Set();
            Assert.IsTrue(dispose.Wait(Bound), "Dispose did not end.");

            Assert.IsTrue(isClearWhileClosing, "The bytes that will never be sent waited in the write buffer for the server to close the channel.");
            Assert.IsTrue(IsWriteBufferClear(shellStream));
        }

        [TestMethod]
        public void DisposeAndClear_TheCloseOfTheChannelThrows_ClearsTheBytesReceivedButNotRead()
        {
            var shellStream = CreateShellStream();
            _channelSessionMock.Setup(p => p.Dispose()).Throws(new SshConnectionException("The connection was lost."));
            var secret = _encoding.GetBytes("s3cr3t-output-that-nobody-read");
            _channelSessionMock.Raise(p => p.DataReceived += null, new ChannelDataEventArgs(5, secret));

            _ = Assert.ThrowsExactly<SshConnectionException>(shellStream.DisposeAndClear);

            Assert.AreEqual(0, NonZeroBytesOfReadBuffer(shellStream).Length, "The unread bytes are still in the read buffer.");
        }

        [TestMethod]
        public void Dispose_TheCloseOfTheChannelThrows_ClearsTheBytesWrittenButNotFlushed()
        {
            var shellStream = CreateShellStream();
            _channelSessionMock.Setup(p => p.Dispose()).Throws(new SshConnectionException("The connection was lost."));
            var secret = _encoding.GetBytes("s3cr3t-password");
            shellStream.Write(secret, 0, secret.Length);

            _ = Assert.ThrowsExactly<SshConnectionException>(shellStream.Dispose);

            Assert.IsTrue(IsWriteBufferClear(shellStream), "The written bytes are still in the write buffer.");
        }

        private static bool IsWriteBufferClear(ShellStream shellStream)
        {
            var writeBuffer = (System.Net.ArrayBuffer)typeof(ShellStream).GetField("_writeBuffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(shellStream);
            return writeBuffer.ActiveLength == 0 && writeBuffer.DangerousGetUnderlyingBuffer().All(b => b == 0);
        }

        private static byte[] NonZeroBytesOfReadBuffer(ShellStream shellStream)
        {
            var readBuffer = (System.Net.ArrayBuffer)typeof(ShellStream).GetField("_readBuffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(shellStream);
            return Array.FindAll(readBuffer.DangerousGetUnderlyingBuffer(), b => b != 0);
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
