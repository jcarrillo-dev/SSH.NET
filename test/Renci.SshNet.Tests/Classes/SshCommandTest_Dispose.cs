using System;
using System.Globalization;
using System.IO;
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
    [TestClass]
    public class SshCommandTest_Dispose : TestBase
    {
        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelSessionMock;
        private string _commandText;
        private Encoding _encoding;
        private SshCommand _sshCommand;
        private Stream _outputStream;
        private Stream _extendedOutputStream;

        protected override void OnInit()
        {
            base.OnInit();

            Arrange();
            Act();
        }

        private void Arrange()
        {
            _sessionMock = new Mock<ISession>(MockBehavior.Strict);
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _commandText = new Random().Next().ToString(CultureInfo.InvariantCulture);
            _encoding = Encoding.UTF8;
            _channelSessionMock = new Mock<IChannelSession>(MockBehavior.Strict);

            var seq = new MockSequence();

            _sessionMock.InSequence(seq).Setup(p => p.CreateChannelSession()).Returns(_channelSessionMock.Object);
            _channelSessionMock.InSequence(seq).Setup(p => p.Open(It.IsAny<CancellationToken>()));
            _channelSessionMock.InSequence(seq).Setup(p => p.SendExecRequest(_commandText)).Returns(true);
            _channelSessionMock.InSequence(seq).Setup(p => p.Dispose());

            _sshCommand = new SshCommand(_sessionMock.Object, _commandText, _encoding);
            _sshCommand.BeginExecute();

            _outputStream = _sshCommand.OutputStream;
            _extendedOutputStream = _sshCommand.ExtendedOutputStream;
        }

        private void Act()
        {
            _sshCommand.Dispose();
        }

        [TestMethod]
        public void ChannelSessionShouldBeDisposedOnce()
        {
            _channelSessionMock.Verify(p => p.Dispose(), Times.Once);
        }

        [TestMethod]
        public void OutputStreamShouldHaveBeenDisposed()
        {
            Assert.AreEqual(-1, ReadByteOfDisposed(_outputStream));
        }

        [TestMethod]
        public void ExtendedOutputStreamShouldHaveBeenDisposed()
        {
            Assert.AreEqual(-1, ReadByteOfDisposed(_extendedOutputStream));
        }

        [TestMethod]
        public void RaisingDisconnectedOnSessionShouldDoNothing()
        {
            _sessionMock.Raise(s => s.Disconnected += null, new EventArgs());
        }

        [TestMethod]
        public void RaisingErrorOccurredOnSessionShouldDoNothing()
        {
            _sessionMock.Raise(s => s.ErrorOccured += null, new ExceptionEventArgs(new Exception()));
        }

        [TestMethod]
        public void InvokingDisposeAgainShouldNotRaiseAnException()
        {
            _sshCommand.Dispose();
        }

        // The message listener thread read the event handlers of the channel before the disposal removed them, and
        // delivers output only after the disposal: it does not enter the buffers of the output streams, which the disposal
        // cleared (writing to a disposed stream fails, and the channel reports that as an exception of the channel).
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void OutputDeliveredAfterDispose_DoesNotEnterTheOutputStreams(bool isExtended)
        {
            var secret = _encoding.GetBytes("UNREAD_SECRET_COMMAND_OUTPUT_123456");
            var flags = BindingFlags.NonPublic | BindingFlags.Instance;

            try
            {
                if (isExtended)
                {
                    _ = typeof(SshCommand).GetMethod("Channel_ExtendedDataReceived", flags).Invoke(_sshCommand, [_channelSessionMock.Object, new ChannelExtendedDataEventArgs(0, secret, 1)]);
                }
                else
                {
                    _ = typeof(SshCommand).GetMethod("Channel_DataReceived", flags).Invoke(_sshCommand, [_channelSessionMock.Object, new ChannelDataEventArgs(0, new ArraySegment<byte>(secret))]);
                }
            }
            catch (TargetInvocationException ex) when (ex.InnerException is ObjectDisposedException)
            {
                // Writing to the disposed stream failed.
            }

            var buffer = (System.Net.ArrayBuffer)typeof(PipeStream).GetField("_buffer", flags).GetValue(isExtended ? _extendedOutputStream : _outputStream);
            Assert.AreEqual(0, buffer.ActiveLength, "What arrived after the disposal entered the output stream.");
            Assert.IsTrue(buffer.DangerousGetUnderlyingBuffer().AsSpan().IndexOfAnyExcept((byte)0) < 0, "What arrived after the disposal is in the array of the output stream.");
        }

        // A stream that was not disposed waits for data that never comes: the test fails then, instead of waiting forever.
        private static int ReadByteOfDisposed(Stream stream)
        {
            var read = Task.Run(stream.ReadByte);
            if (!read.Wait(Bound))
            {
                stream.Dispose();
                Assert.Fail("The stream was not disposed: a read waits for data.");
            }

            return read.Result;
        }
    }
}
