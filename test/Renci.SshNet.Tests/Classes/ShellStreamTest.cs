using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Threading;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// Contains operation for working with SSH Shell.
    /// </summary>
    [TestClass]
    public class ShellStreamTest : TestBase
    {
        private Mock<ISession> _sessionMock;
        private Mock<IConnectionInfo> _connectionInfoMock;
        private Encoding _encoding;
        private string _terminalName;
        private uint _widthColumns;
        private uint _heightRows;
        private uint _widthPixels;
        private uint _heightPixels;
        private Dictionary<TerminalModes, uint> _terminalModes;
        private int _bufferSize;
        private Mock<IChannelSession> _channelSessionMock;

        protected override void OnInit()
        {
            base.OnInit();

            var random = new Random();
            _terminalName = random.Next().ToString(CultureInfo.InvariantCulture);
            _widthColumns = (uint)random.Next();
            _heightRows = (uint)random.Next();
            _widthPixels = (uint)random.Next();
            _heightPixels = (uint)random.Next();
            _terminalModes = new Dictionary<TerminalModes, uint>();
            _bufferSize = random.Next(100, 500);

            _encoding = Encoding.UTF8;
            _sessionMock = new Mock<ISession>(MockBehavior.Strict);
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _connectionInfoMock = new Mock<IConnectionInfo>(MockBehavior.Strict);
            _channelSessionMock = new Mock<IChannelSession>(MockBehavior.Strict);
        }

        [TestMethod] // issue #2190
        public void ReadLine_MultiByteCharacters()
        {
            // bash: /root/menu.sh: Отказан
            const string data1 = "bash: /root/menu.sh: \u041e\u0442\u043a\u0430\u0437\u0430\u043d";
            // о в доступе
            const string data2 = "\u043e \u0432 \u0434\u043e\u0441\u0442\u0443\u043f\u0435";
            // done
            const string data3 = "done";

            var shellStream = CreateShellStream();

            var channelDataPublishThread = new Thread(() =>
                {
                    _channelSessionMock.Raise(p => p.DataReceived += null,
                        new ChannelDataEventArgs(5, _encoding.GetBytes(data1)));
                    Thread.Sleep(50);
                    _channelSessionMock.Raise(p => p.DataReceived += null,
                        new ChannelDataEventArgs(5, _encoding.GetBytes(data2 + "\r\n")));
                    _channelSessionMock.Raise(p => p.DataReceived += null,
                        new ChannelDataEventArgs(5, _encoding.GetBytes(data3 + "\r\n")));
                });
            channelDataPublishThread.Start();

            Assert.AreEqual(data1 + data2, shellStream.ReadLine());
            Assert.AreEqual(data3, shellStream.ReadLine());

            channelDataPublishThread.Join();
        }

        [TestMethod]
        public void Write_Text_ShouldWriteNothingWhenTextIsNull()
        {
            var shellStream = CreateShellStream();
            const string text = null;

            shellStream.Write(text);

            _channelSessionMock.VerifyAll();
        }

        [TestMethod]
        public void WriteLine_Line_ShouldOnlyWriteLineTerminatorWhenLineIsNull()
        {
            var shellStream = CreateShellStream();
            const string line = null;
            var lineTerminator = _encoding.GetBytes("\r");

            _ = _channelSessionMock.Setup(p => p.SendData(
                                       It.Is<byte[]>(data => data.Take(lineTerminator.Length).IsEqualTo(lineTerminator)),
                                       0,
                                       lineTerminator.Length));

            shellStream.WriteLine(line);

            _channelSessionMock.VerifyAll();
        }

        [TestMethod]
        public void Dispose_DataReceivedWhileChannelIsClosing_ShouldNotDeadlock()
        {
            EventHandler<ChannelDataEventArgs> dataReceived = null;
            _ = _channelSessionMock.SetupAdd(p => p.DataReceived += It.IsAny<EventHandler<ChannelDataEventArgs>>())
                                   .Callback<EventHandler<ChannelDataEventArgs>>(handler => dataReceived = handler);
            _ = _channelSessionMock.SetupRemove(p => p.DataReceived -= It.IsAny<EventHandler<ChannelDataEventArgs>>());

            var shellStream = CreateShellStream();
            Assert.IsNotNull(dataReceived);

            var dataDelivered = false;
            _ = _channelSessionMock.Setup(p => p.Dispose())
                                   .Callback(() =>
                                       {
                                           // Closing the channel waits for the server to close it, which is processed on the
                                           // message listener thread. That thread may first have to deliver data that was received
                                           // before the event handler was removed; it must not block on the stream.
                                           var messageListener = new Thread(() => dataReceived(_channelSessionMock.Object, new ChannelDataEventArgs(5, new byte[] { 1 })));
                                           messageListener.Start();
                                           dataDelivered = messageListener.Join(TimeSpan.FromSeconds(5));
                                       });

            shellStream.Dispose();

            Assert.IsTrue(dataDelivered, "Data received while closing the channel was not delivered: the stream lock was held.");
            _channelSessionMock.Verify(p => p.Dispose(), Times.Once);
        }

        [TestMethod]
        public void Write_AfterDispose_ThrowsObjectDisposedException()
        {
            var shellStream = CreateShellStream();

            _channelSessionMock.Setup(p => p.Dispose());

            shellStream.Dispose();

            var bytes = _encoding.GetBytes("Hello World!");

            Assert.ThrowsExactly<ObjectDisposedException>(() => shellStream.Write(bytes, 0, bytes.Length));
        }

        [TestMethod]
        public void ChangeWindowSize_AfterDispose_ThrowsObjectDisposedException()
        {
            var shellStream = CreateShellStream();

            _channelSessionMock.Setup(p => p.Dispose());

            shellStream.Dispose();

            Assert.ThrowsExactly<ObjectDisposedException>(() => shellStream.ChangeWindowSize(80, 25, 0, 0));
        }

        [TestMethod]
        public void ChangeWindowSize_SendsWindowChangeRequest()
        {
            var shellStream = CreateShellStream();

            _channelSessionMock.Setup(s => s.SendWindowChangeRequest(80, 25, 0, 1));

            shellStream.ChangeWindowSize(80, 25, 0, 1);

            _channelSessionMock.Verify(v => v.SendWindowChangeRequest(80, 25, 0, 1), Times.Once());
        }

        [TestMethod]
        public void Read_SessionErrorOccurred_ShouldReturnZero()
        {
            // When the connection is lost, the session raises ErrorOccured but not Disconnected, and the server
            // cannot close the channel anymore: a blocked read must not wait for data that will never arrive.
            var shellStream = CreateShellStream();
            var errors = new List<ExceptionEventArgs>();
            shellStream.ErrorOccurred += (sender, e) => errors.Add(e);
            _channelSessionMock.Setup(p => p.Dispose());

            var read = new Thread(() => _ = shellStream.Read(new byte[16], 0, 16)) { IsBackground = true };
            read.Start();
            Thread.Sleep(100);

            var connectionLost = new SshConnectionException("An established connection was aborted by the server.", DisconnectReason.ConnectionLost);
            _sessionMock.Raise(p => p.ErrorOccured += null, new ExceptionEventArgs(connectionLost));

            Assert.IsTrue(read.Join(TimeSpan.FromSeconds(5)), "Read did not return after the session error.");
            Assert.AreEqual(0, shellStream.Read(new byte[16], 0, 16));
            Assert.HasCount(1, errors);
            Assert.AreSame(connectionLost, errors[0].Exception);
            Assert.IsFalse(shellStream.CanWrite);
            _channelSessionMock.Verify(p => p.Dispose(), Times.Once);
        }

        [TestMethod]
        public void Flush_ClearsTheSentBytesFromTheWriteBuffer()
        {
            var shellStream = CreateShellStream();
            byte[] sent = null;
            _channelSessionMock.Setup(p => p.SendData(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>()))
                .Callback<byte[], int, int>((data, offset, count) => sent = data.AsSpan(offset, count).ToArray());
            var secret = _encoding.GetBytes("s3cr3t-password");

            shellStream.Write(secret, 0, secret.Length);
            shellStream.Flush();

            CollectionAssert.AreEqual(secret, sent);
            Assert.IsTrue(IsWriteBufferClear(shellStream), "The sent bytes are still in the write buffer.");
        }

        [TestMethod]
        public void Flush_SendDataThrows_ClearsAndDiscardsTheWrittenBytes()
        {
            var shellStream = CreateShellStream();
            _channelSessionMock.Setup(p => p.SendData(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>()))
                .Throws(new SshConnectionException("The channel is closed."));
            var secret = _encoding.GetBytes("s3cr3t-password");
            shellStream.Write(secret, 0, secret.Length);

            Assert.ThrowsExactly<SshConnectionException>(shellStream.Flush);
            shellStream.Flush();

            Assert.IsTrue(IsWriteBufferClear(shellStream), "The bytes that could not be sent are still in the write buffer.");
            _channelSessionMock.Verify(p => p.SendData(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>()), Times.Once);
        }

        [TestMethod]
        public void Dispose_ClearsTheBytesWrittenButNotFlushed()
        {
            var shellStream = CreateShellStream();
            _channelSessionMock.Setup(p => p.Dispose());
            var secret = _encoding.GetBytes("s3cr3t-password");
            shellStream.Write(secret, 0, secret.Length);

            shellStream.Dispose();

            Assert.IsTrue(IsWriteBufferClear(shellStream), "The written bytes are still in the write buffer after Dispose.");
        }

        private static bool IsWriteBufferClear(ShellStream shellStream)
        {
            var writeBuffer = (System.Net.ArrayBuffer)typeof(ShellStream).GetField("_writeBuffer", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(shellStream)!;
            return writeBuffer.DangerousGetUnderlyingBuffer().AsSpan().IndexOfAnyExcept((byte)0) < 0;
        }

        private ShellStream CreateShellStream()
        {
            _sessionMock.Setup(p => p.ConnectionInfo).Returns(_connectionInfoMock.Object);
            _connectionInfoMock.Setup(p => p.Encoding).Returns(_encoding);
            _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelSessionMock.Object);
            _channelSessionMock.Setup(p => p.Open());
            _channelSessionMock.Setup(p => p.SendPseudoTerminalRequest(_terminalName, _widthColumns, _heightRows,
                _widthPixels, _heightPixels, _terminalModes)).Returns(true);
            _channelSessionMock.Setup(p => p.SendShellRequest()).Returns(true);

            return new ShellStream(_sessionMock.Object,
                                   _terminalName,
                                   _widthColumns,
                                   _heightRows,
                                   _widthPixels,
                                   _heightPixels,
                                   _terminalModes,
                                   _bufferSize);
        }
    }
}
