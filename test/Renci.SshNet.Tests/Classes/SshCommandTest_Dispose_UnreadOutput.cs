using System;
using System.IO;
using System.Reflection;
using System.Text;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The output of a command that nobody read must not outlive the command: it may be the content of a file.
    /// </summary>
    [TestClass]
    public class SshCommandTest_Dispose_UnreadOutput : TestBase
    {
        private static readonly byte[] Secret = Encoding.ASCII.GetBytes("s3cr3t-output-that-nobody-read");

        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelSessionMock;
        private SshCommand _sshCommand;

        protected override void OnInit()
        {
            base.OnInit();

            _sessionMock = new Mock<ISession>();
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _channelSessionMock = new Mock<IChannelSession>();
            _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelSessionMock.Object);
            _channelSessionMock.Setup(p => p.SendExecRequest("command")).Returns(true);

            _sshCommand = new SshCommand(_sessionMock.Object, "command", Encoding.UTF8);
            _ = _sshCommand.BeginExecute();
        }

        [TestMethod]
        public void Dispose_ClearsTheOutputThatWasNotRead()
        {
            var outputStream = _sshCommand.OutputStream;
            var extendedOutputStream = _sshCommand.ExtendedOutputStream;
            _channelSessionMock.Raise(c => c.DataReceived += null, new ChannelDataEventArgs(5, (byte[])Secret.Clone()));
            _channelSessionMock.Raise(c => c.ExtendedDataReceived += null, new ChannelExtendedDataEventArgs(5, (byte[])Secret.Clone(), 1));
            var outputArray = Buffer(outputStream);
            var extendedOutputArray = Buffer(extendedOutputStream);

            Assert.AreEqual(10, outputStream.Read(new byte[10], 0, 10));
            CollectionAssert.AreEqual(Secret.AsSpan(10).ToArray(), Array.FindAll(outputArray, b => b != 0));
            CollectionAssert.AreEqual(Secret, Array.FindAll(extendedOutputArray, b => b != 0));

            _sshCommand.Dispose();

            Assert.AreEqual(0, Array.FindAll(outputArray, b => b != 0).Length, "The unread output is still in the buffer after Dispose.");
            Assert.AreEqual(0, Array.FindAll(extendedOutputArray, b => b != 0).Length, "The unread extended output is still in the buffer after Dispose.");
            Assert.AreEqual(-1, outputStream.ReadByte());
            Assert.AreEqual(-1, extendedOutputStream.ReadByte());
        }

        [TestMethod]
        public void Dispose_TheCloseOfTheChannelThrows_ClearsTheOutputThatWasNotRead()
        {
            var outputStream = _sshCommand.OutputStream;
            _channelSessionMock.Raise(c => c.DataReceived += null, new ChannelDataEventArgs(5, (byte[])Secret.Clone()));
            var outputArray = Buffer(outputStream);
            _channelSessionMock.Setup(p => p.Dispose()).Throws(new SshConnectionException("The connection was lost."));

            _ = Assert.ThrowsExactly<SshConnectionException>(_sshCommand.Dispose);

            Assert.AreEqual(0, Array.FindAll(outputArray, b => b != 0).Length, "The unread output is still in the buffer after Dispose.");
        }

        [TestMethod]
        public void ChannelClosed_KeepsTheUnreadOutputUntilTheCommandIsDisposed()
        {
            var outputStream = _sshCommand.OutputStream;
            _channelSessionMock.Raise(c => c.DataReceived += null, new ChannelDataEventArgs(5, (byte[])Secret.Clone()));
            var outputArray = Buffer(outputStream);

            // The command ended: its streams are closed to signal the end of the output, which can still be read.
            _channelSessionMock.Raise(c => c.Closed += null, new ChannelEventArgs(5));

            var read = new byte[Secret.Length - 10];
            Assert.AreEqual(read.Length, outputStream.Read(read, 0, read.Length));
            CollectionAssert.AreEqual(Secret.AsSpan(0, read.Length).ToArray(), read);
            CollectionAssert.AreEqual(Secret.AsSpan(read.Length).ToArray(), Array.FindAll(outputArray, b => b != 0));

            _sshCommand.Dispose();

            Assert.AreEqual(0, Array.FindAll(outputArray, b => b != 0).Length, "The unread output is still in the buffer after Dispose.");
        }

        [TestMethod]
        public void BeginExecute_Again_ClearsTheUnreadOutputOfThePreviousExecution()
        {
            var outputStream = _sshCommand.OutputStream;
            var extendedOutputStream = _sshCommand.ExtendedOutputStream;
            _channelSessionMock.Raise(c => c.DataReceived += null, new ChannelDataEventArgs(5, (byte[])Secret.Clone()));
            _channelSessionMock.Raise(c => c.ExtendedDataReceived += null, new ChannelExtendedDataEventArgs(5, (byte[])Secret.Clone(), 1));
            var outputArray = Buffer(outputStream);
            var extendedOutputArray = Buffer(extendedOutputStream);
            _channelSessionMock.Raise(c => c.Closed += null, new ChannelEventArgs(5));

            _ = _sshCommand.BeginExecute();

            Assert.AreNotSame(outputStream, _sshCommand.OutputStream);
            Assert.AreEqual(0, Array.FindAll(outputArray, b => b != 0).Length, "The unread output of the previous execution is still in its buffer.");
            Assert.AreEqual(0, Array.FindAll(extendedOutputArray, b => b != 0).Length, "The unread extended output of the previous execution is still in its buffer.");
        }

        private static byte[] Buffer(Stream pipeStream)
        {
            var buffer = (System.Net.ArrayBuffer)typeof(PipeStream).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(pipeStream);
            return buffer.DangerousGetUnderlyingBuffer();
        }
    }
}
