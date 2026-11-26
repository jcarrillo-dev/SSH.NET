using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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
    /// <summary>
    /// <see cref="SftpClient.ReadFile(string, long, long, Stream, Action{ulong})"/> against a simulated SFTP server: the
    /// real client, SFTP session and channel over a session that answers the SFTP requests from a file in memory and
    /// records them.
    /// </summary>
    [TestClass]
    public partial class SftpClientTest_ReadFile
    {
        // With this buffer size each read request asks for 1000 bytes: 13 bytes go to the fields of SSH_FXP_DATA.
        private const uint BufferSize = 1013;
        private const int ChunkSize = 1000;
        private const int MaxPendingReads = 100;
        private const string Path = "/home/user/file.bin";

        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        private SftpServer _server;
        private SftpClient _client;

        [TestCleanup]
        public void Cleanup()
        {
            _client?.Dispose();
        }

        [TestMethod]
        [DataRow(5000L, 23500L)]
        [DataRow(5000L, 250000L)]
        [DataRow(0L, 300000L)]
        [DataRow(500L, 299500L)]
        public void ReadFile_RequestsOnlyTheRange_AllOfThemFromTheStart(long offset, long length)
        {
            var file = FileOfLength(300000);
            Connect(file);
            using var output = new CapturingStream();
            var readsAtFirstWrite = -1;
            output.BeforeWrite = _ => readsAtFirstWrite = readsAtFirstWrite < 0 ? _server.Reads.Count : readsAtFirstWrite;

            var read = _client.ReadFile(Path, offset, length, output);

            Assert.AreEqual(length, read);
            CollectionAssert.AreEqual(file.AsSpan((int)offset, (int)length).ToArray(), output.Content.ToArray());
            AssertReadsWithin(offset, length);
            Assert.AreEqual(length, _server.Reads.Sum(r => r.Length), "Each byte of the range is requested once.");
            Assert.AreEqual((int)Math.Min(MaxPendingReads, (length + ChunkSize - 1) / ChunkSize), readsAtFirstWrite, "The reads the range needs are not all in flight from the start.");
            Assert.AreEqual(1, _server.Closes, "The handle is closed once.");
            Assert.AreEqual(0, _server.ReadsUnansweredAtClose, "The close waited behind reads that were still in flight.");
            Assert.AreEqual(0, _server.Fstats, "The end is known: no fstat is needed.");
            AssertCleared(output);
        }

        [TestMethod]
        public void ReadFile_AnswersShortAndOutOfOrder_TheRangeArrivesWholeAndInOrder()
        {
            var file = FileOfLength(100000);
            Connect(file);

            // The 24 reads of the range are answered only when all of them have arrived, from the last to the first, and
            // with 700 bytes at most: the gaps are asked for again.
            _server.HoldReadsUntil = 24;
            _server.MaxDataPerAnswer = 700;
            using var output = new CapturingStream();

            var read = RunBounded(() => _client.ReadFile(Path, 5000, 23500, output));

            Assert.AreEqual(23500, read);
            CollectionAssert.AreEqual(file.AsSpan(5000, 23500).ToArray(), output.Content.ToArray());
            AssertReadsWithin(5000, 23500);
            Assert.AreEqual(0, _server.ReadsUnansweredAtClose, "The close waited behind reads that were still in flight.");
            AssertCleared(output);
        }

        [TestMethod]
        [DataRow(4000L, 20000L, 6000L)]
        [DataRow(10000L, 5000L, 0L)]
        [DataRow(20000L, 5000L, 0L)]
        public void ReadFile_FileShorterThanTheRange_ReturnsWhatWasRead(long offset, long length, long expected)
        {
            var file = FileOfLength(10000);
            Connect(file);
            using var output = new CapturingStream();

            var read = _client.ReadFile(Path, offset, length, output);

            Assert.AreEqual(expected, read);
            CollectionAssert.AreEqual(file.Skip((int)offset).Take((int)expected).ToArray(), output.Content.ToArray());
            AssertReadsWithin(offset, length);
            Assert.AreEqual(1, _server.Closes, "The handle is closed once.");
            AssertCleared(output);
        }

        [TestMethod]
        public void ReadFile_LengthZero_SendsNoReadAndClosesTheHandle()
        {
            Connect(FileOfLength(10000));
            using var output = new CapturingStream();

            var read = _client.ReadFile(Path, 5000, 0, output);

            Assert.AreEqual(0, read);
            Assert.AreEqual(0, _server.Reads.Count, "A read request was sent for an empty range.");
            Assert.AreEqual(1, _server.Opens.Count, "The file is opened, so that a missing one is reported.");
            Assert.AreEqual(1, _server.Closes, "The handle is closed once.");
            Assert.AreEqual(0, output.Arrays.Count);
        }

        [TestMethod]
        [DataRow("error")]
        [DataRow("disconnected")]
        [DataRow("dispose")]
        public void ReadFile_TheSessionGoesAwayMidway_TheWaitIsWokenAndTheReadFails(string how)
        {
            var file = FileOfLength(100000);
            Connect(file);

            // The server answers 5 of the 24 reads and never the others.
            _server.AnswerReadsUpTo = 5;
            using var output = new CapturingStream();
            var reading = Task.Run(() => _client.ReadFile(Path, 5000, 23500, output));
            Assert.IsTrue(SpinWait.SpinUntil(() => output.Arrays.Count == 5 && _server.Reads.Count == 24, Bound), "The read did not get to wait for the server.");
            Assert.IsFalse(reading.IsCompleted);

            switch (how)
            {
                case "error":
                    _server.RaiseErrorOccurred(new SshConnectionException("The connection was lost."));
                    break;
                case "disconnected":
                    _server.RaiseDisconnected();
                    break;
                default:
                    _client.Dispose();
                    break;
            }

            Assert.AreEqual(0, Task.WaitAny([reading], Bound), "The read still waits for the server after the session went away.");
            var ex = Assert.Throws<AggregateException>(reading.Wait).InnerException;
            Assert.IsInstanceOfType<SshException>(ex);
            Assert.AreEqual(
                how switch
                {
                    "error" => "The connection was lost.",
                    "disconnected" => "Connection was closed by the server.",
                    _ => "Channel was closed."
                },
                ex.Message);
            CollectionAssert.AreEqual(file.AsSpan(5000, 5000).ToArray(), output.Content.ToArray());
            AssertCleared(output);
        }

        [TestMethod]
        [DataRow(5000L + 23500L, 23000L)]
        [DataRow(5000L + 10000L, 9000L)]
        public void ReadFile_TheServerAnswersMoreThanAsked_NothingPastWhatWasAskedIsWritten(long endOfTheRead, long written)
        {
            var file = FileOfLength(100000);
            Connect(file);

            // The read that ends at endOfTheRead (the last one of the range, or one in the middle) is answered with 100
            // bytes more: the read fails there, and what was written before it is all that was asked for.
            _server.ExtraBytesFor = (ulong)endOfTheRead;
            _server.ExtraBytes = 100;
            using var output = new CapturingStream();

            var ex = Assert.Throws<SshException>(() => _client.ReadFile(Path, 5000, 23500, output));

            Assert.AreEqual("The server returned more data than was requested.", ex.Message);
            Assert.AreEqual(written, output.Content.Length, "Bytes were written past what was asked for.");
            CollectionAssert.AreEqual(file.AsSpan(5000, (int)written).ToArray(), output.Content.ToArray());
            Assert.AreEqual(1, _server.Closes, "The handle is still closed.");
            AssertCleared(output);
        }

        [TestMethod]
        public void ReadFile_TheOutputThrows_ItsExceptionIsThrownAndTheHandleClosed()
        {
            Connect(FileOfLength(100000));
            var failure = new IOException("The disk is full.");
            using var output = new CapturingStream();
            output.BeforeWrite = index =>
            {
                if (index == 2)
                {
                    throw failure;
                }
            };

            var ex = Assert.Throws<IOException>(() => _client.ReadFile(Path, 5000, 23500, output));

            Assert.AreSame(failure, ex);
            Assert.AreEqual(1, _server.Closes, "The handle is still closed.");
            AssertCleared(output);
        }

        [TestMethod]
        public void ReadFile_TheOutputThrowsAndTheCloseFailsWithInvalidOperationException_ItsExceptionIsThrown()
        {
            Connect(FileOfLength(100000));

            // The close request fails as it does when the channel closes between the check of the channel and the send
            // of the request.
            _server.CloseFailure = new InvalidOperationException("The session is not open.");
            var failure = new IOException("The disk is full.");
            using var output = new CapturingStream();
            output.BeforeWrite = index =>
            {
                if (index == 2)
                {
                    throw failure;
                }
            };

            var ex = Assert.Throws<IOException>(() => _client.ReadFile(Path, 5000, 23500, output));

            Assert.AreSame(failure, ex);
            Assert.AreEqual(1, _server.Closes, "The handle was not closed.");
            AssertCleared(output);
        }

        // The callback reports, after each write and on the thread that reads, what has been written so far: in order, and
        // without a work item of the thread pool for each answer.
        [TestMethod]
        public void ReadFile_ReportsTheBytesReadAfterEachWriteOnTheCallingThread()
        {
            Connect(FileOfLength(100000));
            using var output = new CapturingStream();
            var reports = new List<(ulong Reported, long Written, int Thread)>();

            // Under a lock: a callback that ran on the thread pool would run on several threads at once.
            var read = _client.ReadFile(Path, 5000, 23500, output, r =>
            {
                lock (reports)
                {
                    reports.Add((r, output.Written, Environment.CurrentManagedThreadId));
                }
            });

            Assert.AreEqual(23500, read);

            lock (reports)
            {
                Assert.AreEqual(output.Arrays.Count, reports.Count, "There is not one report for each write when ReadFile returns.");
            }

            foreach (var (reported, written, thread) in reports)
            {
                Assert.AreEqual((ulong)written, reported, "A report does not say what had been written when it was made.");
                Assert.AreEqual(Environment.CurrentManagedThreadId, thread, "The callback ran on another thread.");
            }

            Assert.AreEqual(23500UL, reports[^1].Reported);
        }

        [TestMethod]
        public void ReadFile_InvalidArguments_Throw()
        {
            Connect(FileOfLength(10));
            using var output = new CapturingStream();

            Assert.AreEqual("offset", Assert.Throws<ArgumentOutOfRangeException>(() => _client.ReadFile(Path, -1, 1, output)).ParamName);
            Assert.AreEqual("length", Assert.Throws<ArgumentOutOfRangeException>(() => _client.ReadFile(Path, 0, -1, output)).ParamName);
            Assert.AreEqual("output", Assert.Throws<ArgumentNullException>(() => _client.ReadFile(Path, 0, 1, null)).ParamName);
            Assert.Throws<ArgumentException>(() => _client.ReadFile(" ", 0, 1, output));
            Assert.AreEqual(0, _server.Opens.Count);
        }

#if NET
        // The output gets the arrays that hold the answers of the server, which the garbage collector does not move:
        // no intermediate copy is made where the bytes of the file could stay.
        [TestMethod]
        public void ReadFile_TheOutputGetsThePinnedArraysOfTheAnswers()
        {
            Connect(FileOfLength(100000));
            var witness = Renci.SshNet.Tests.Common.PinnedArrayAssert.CreateWitness();
            using var output = new CapturingStream();

            _ = _client.ReadFile(Path, 5000, 23500, output);

            Assert.AreEqual(24, output.Arrays.Count);

            foreach (var array in output.Arrays.Distinct())
            {
                Renci.SshNet.Tests.Common.PinnedArrayAssert.IsPinned(array, witness, "The output got an array that is not pinned.");
            }
        }
#endif

        private void Connect(byte[] file)
        {
            var socketFactoryMock = new Mock<ISocketFactory>(MockBehavior.Strict);
            var serviceFactoryMock = new Mock<IServiceFactory>(MockBehavior.Strict);
            var connInfo = new PasswordConnectionInfo("host", "user", "pwd");
            _server = new SftpServer(connInfo, file);
            var concreteServiceFactory = new ServiceFactory();

            serviceFactoryMock.Setup(p => p.CreateSocketFactory()).Returns(socketFactoryMock.Object);
            serviceFactoryMock.Setup(p => p.CreateSession(It.IsAny<ConnectionInfo>(), socketFactoryMock.Object)).Returns(_server);
            serviceFactoryMock.Setup(p => p.CreateSftpResponseFactory()).Returns(concreteServiceFactory.CreateSftpResponseFactory);
            serviceFactoryMock
                .Setup(p => p.CreateSftpSession(_server, It.IsAny<int>(), It.IsAny<Encoding>(), It.IsAny<ISftpResponseFactory>()))
                .Returns(concreteServiceFactory.CreateSftpSession);

            _client = new SftpClient(connInfo, false, serviceFactoryMock.Object) { BufferSize = BufferSize };
            _client.Connect();
        }

        private void AssertReadsWithin(long offset, long length)
        {
            foreach (var (readOffset, readLength) in _server.Reads)
            {
                Assert.IsTrue(
                    readOffset >= (ulong)offset && readOffset + readLength <= (ulong)(offset + length),
                    $"A read of [{readOffset}, {readOffset + readLength}) went out of the range [{offset}, {offset + length}).");
            }
        }

        // What the output got was the file data in the arrays of the answers: once ReadFile returns, they are cleared.
        private static void AssertCleared(CapturingStream output)
        {
            foreach (var array in output.Arrays)
            {
                Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept((byte)0), "An array with the file data was not cleared.");
            }
        }

        private static T RunBounded<T>(Func<T> action)
        {
            var task = Task.Run(action);
            Assert.AreEqual(0, Task.WaitAny([task], Bound), "The read did not finish: the server waits for all the reads of the range before answering.");
            return task.GetAwaiter().GetResult();
        }

        private static byte[] FileOfLength(int length)
        {
            var file = new byte[length];

            for (var i = 0; i < file.Length; i++)
            {
                // Never 0, so that a cleared array cannot be taken for one with data.
                file[i] = (byte)((i % 251) + 1);
            }

            return file;
        }

#pragma warning disable IDE0022 // Use block body for method
#pragma warning disable IDE0025 // Use block body for property
#pragma warning disable IDE0027 // Use block body for accessor
        /// <summary>
        /// A stream that keeps a copy of what is written, and the arrays it was given.
        /// </summary>
        private sealed class CapturingStream : Stream
        {
            private long _written;

            public MemoryStream Content { get; } = new();

            /// <summary>Gets the bytes written so far; it can be read after the stream is disposed.</summary>
            public long Written => Interlocked.Read(ref _written);

            public List<byte[]> Arrays { get; } = [];

            public Action<int> BeforeWrite { get; set; }

            public override bool CanRead => false;

            public override bool CanSeek => false;

            public override bool CanWrite => true;

            public override long Length => Content.Length;

            public override long Position
            {
                get => Content.Position;
                set => throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                BeforeWrite?.Invoke(Arrays.Count);
                Arrays.Add(buffer);
                Content.Write(buffer, offset, count);
                _ = Interlocked.Add(ref _written, count);
            }

            public override void Flush()
            {
            }

            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    Content.Dispose();
                }

                base.Dispose(disposing);
            }
        }

#pragma warning disable CS0067 // event is unused
#pragma warning disable IDE0010 // Populate switch: the other requests are answered as unsupported
        /// <summary>
        /// A session whose only channel is an SFTP server: it answers the requests from a file in memory, in the order
        /// they arrive unless told otherwise, and records the read requests.
        /// </summary>
        private sealed class SftpServer(ConnectionInfo connectionInfo, byte[] file) : ISession
        {
            private const uint ChannelNumber = 0;
            private static readonly byte[] Handle = "h"u8.ToArray();

            private readonly Lock _lock = new();
            private readonly List<(uint Id, ulong Offset, uint Length)> _held = [];
            private readonly MemoryStream _incoming = new();
            private int _answeredReads;

            /// <summary>Gets the read requests, as they arrived.</summary>
            public List<(ulong Offset, uint Length)> Reads { get; } = [];

            public List<string> Opens { get; } = [];

            // What the wait for the close of a channel throws, when a test sets it.
            public Exception ChannelCloseFailure { get; set; }

            public int Closes { get; private set; }

            public int Fstats { get; private set; }

            /// <summary>Gets the read requests that had not been answered when the first close arrived.</summary>
            public int ReadsUnansweredAtClose { get; private set; } = -1;

            /// <summary>Gets or sets the number of read requests to hold before answering them, from the last one.</summary>
            public int? HoldReadsUntil { get; set; }

            /// <summary>Gets or sets the number of read requests that are answered; the following ones never are.</summary>
            public int? AnswerReadsUpTo { get; set; }

            /// <summary>Gets or sets the most bytes of an answer to a read.</summary>
            public int? MaxDataPerAnswer { get; set; }

            /// <summary>Gets or sets the end of the read request whose answer carries <see cref="ExtraBytes"/> more.</summary>
            public ulong? ExtraBytesFor { get; set; }

            public int ExtraBytes { get; set; }

            /// <summary>Gets or sets the exception that the send of a close request throws.</summary>
            public Exception CloseFailure { get; set; }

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

            public void RaiseErrorOccurred(Exception exception)
            {
                lock (_lock)
                {
                    ErrorOccured?.Invoke(this, new ExceptionEventArgs(exception));
                }
            }

            public void RaiseDisconnected()
            {
                lock (_lock)
                {
                    Disconnected?.Invoke(this, EventArgs.Empty);
                }
            }

            /// <summary>Delivers bytes from the server to the channel as they are, as a part of a packet that is cut.</summary>
            public void SendRaw(byte[] data)
            {
                lock (_lock)
                {
                    ChannelDataReceived?.Invoke(this, new MessageEventArgs<ChannelDataMessage>(new ChannelDataMessage(ChannelNumber, data)));
                }
            }

            public void SendMessage(Message message)
            {
                // One message at a time, as the message listener of a real session delivers them.
                lock (_lock)
                {
                    switch (message)
                    {
                        case ChannelOpenMessage:
                            ChannelOpenConfirmationReceived?.Invoke(this, new MessageEventArgs<ChannelOpenConfirmationMessage>(new ChannelOpenConfirmationMessage(ChannelNumber, int.MaxValue, int.MaxValue, ChannelNumber)));
                            break;
                        case ChannelRequestMessage:
                            ChannelSuccessReceived?.Invoke(this, new MessageEventArgs<ChannelSuccessMessage>(new ChannelSuccessMessage(ChannelNumber)));
                            break;
                        case ChannelDataMessage data:
                            _incoming.Write(data.Data, data.Offset, data.Size);
                            HandlePackets();
                            break;
                        default:
                            break;
                    }
                }
            }

            private void HandlePackets()
            {
                var buffer = _incoming.ToArray();
                var position = 0;

                while (buffer.Length - position >= 4)
                {
                    var length = (int)BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(position));

                    if (buffer.Length - position - 4 < length)
                    {
                        break;
                    }

                    HandlePacket(buffer.AsSpan(position + 4, length));
                    position += 4 + length;
                }

                _incoming.SetLength(0);
                _incoming.Write(buffer, position, buffer.Length - position);
            }

            private void HandlePacket(ReadOnlySpan<byte> packet)
            {
                var type = (SftpMessageTypes)packet[0];

                if (type == SftpMessageTypes.Init)
                {
                    Answer(new SftpVersionResponse() { Version = 3 });
                    return;
                }

                var id = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(1));
                var body = packet.Slice(5);

                switch (type)
                {
                    case SftpMessageTypes.RealPath:
                        var path = Encoding.UTF8.GetString(ReadString(ref body).ToArray());
                        Answer(new SftpNameResponse(3, Encoding.UTF8)
                        {
                            ResponseId = id,
                            Files = [new(path == "." ? "/home/user" : path, new SftpFileAttributes(default, default, default, default, default, default, default))]
                        });
                        break;
                    case SftpMessageTypes.Open:
                        Opens.Add(Encoding.UTF8.GetString(ReadString(ref body).ToArray()));
                        Answer(new SftpHandleResponse(3) { ResponseId = id, Handle = Handle });
                        break;
                    case SftpMessageTypes.Read:
                        _ = ReadString(ref body);
                        var offset = BinaryPrimitives.ReadUInt64BigEndian(body);
                        var count = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(8));
                        Reads.Add((offset, count));
                        Read(id, offset, count);
                        break;
                    case SftpMessageTypes.Close:
                        if (Closes++ == 0)
                        {
                            ReadsUnansweredAtClose = Reads.Count - _answeredReads;
                        }

                        if (CloseFailure is not null)
                        {
                            throw CloseFailure;
                        }

                        Answer(new SftpStatusResponse(3) { ResponseId = id, StatusCode = StatusCode.Ok });
                        break;
                    case SftpMessageTypes.FStat:
                        Fstats++;
                        AnswerSize(id, (ulong)file.Length);
                        break;
                    default:
                        Answer(new SftpStatusResponse(3) { ResponseId = id, StatusCode = StatusCode.OperationUnsupported });
                        break;
                }
            }

            private void Read(uint id, ulong offset, uint count)
            {
                if (Reads.Count > AnswerReadsUpTo)
                {
                    return;
                }

                if (HoldReadsUntil is int hold && Reads.Count <= hold)
                {
                    _held.Add((id, offset, count));

                    if (_held.Count < hold)
                    {
                        return;
                    }

                    for (var i = _held.Count - 1; i >= 0; i--)
                    {
                        AnswerRead(_held[i].Id, _held[i].Offset, _held[i].Length);
                    }

                    _held.Clear();
                    return;
                }

                AnswerRead(id, offset, count);
            }

            private void AnswerRead(uint id, ulong offset, uint count)
            {
                _answeredReads++;

                if (offset >= (ulong)file.Length)
                {
                    Answer(new SftpStatusResponse(3) { ResponseId = id, StatusCode = StatusCode.Eof });
                    return;
                }

                var length = (int)Math.Min(count, (ulong)file.Length - offset);

                if (MaxDataPerAnswer is int max)
                {
                    length = Math.Min(length, max);
                }

                if (offset + count == ExtraBytesFor)
                {
                    length = (int)Math.Min((ulong)(length + ExtraBytes), (ulong)file.Length - offset);
                }

                Answer(new SftpDataResponse(3) { ResponseId = id, Data = new ArraySegment<byte>(file, (int)offset, length) });
            }

            // SSH_FXP_ATTRS with the size only (SftpAttrsResponse cannot be written).
            private void AnswerSize(uint id, ulong size)
            {
                var packet = new byte[4 + 1 + 4 + 4 + 8];
                BinaryPrimitives.WriteUInt32BigEndian(packet, (uint)(packet.Length - 4));
                packet[4] = (byte)SftpMessageTypes.Attrs;
                BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(5), id);
                BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(9), 0x00000001); // SSH_FILEXFER_ATTR_SIZE
                BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(13), size);
                ChannelDataReceived?.Invoke(this, new MessageEventArgs<ChannelDataMessage>(new ChannelDataMessage(ChannelNumber, packet)));
            }

            private static ReadOnlySpan<byte> ReadString(ref ReadOnlySpan<byte> body)
            {
                var length = (int)BinaryPrimitives.ReadUInt32BigEndian(body);
                var value = body.Slice(4, length);
                body = body.Slice(4 + length);
                return value;
            }

            private void Answer(SftpMessage response)
            {
                ChannelDataReceived?.Invoke(this, new MessageEventArgs<ChannelDataMessage>(new ChannelDataMessage(ChannelNumber, response.GetBytes())));
            }

            public bool IsConnected => true;

            public SemaphoreSlim SessionSemaphore { get; } = new(10);

            public IChannelSession CreateChannelSession() => new ChannelSession(this, ChannelNumber, int.MaxValue, int.MaxValue);

            public WaitHandle MessageListenerCompleted => throw new NotImplementedException();

            public ILoggerFactory SessionLoggerFactory => NullLoggerFactory.Instance;

            public void Connect()
            {
            }

            public Task ConnectAsync(CancellationToken cancellationToken) => throw new NotImplementedException();

            public IChannelDirectTcpip CreateChannelDirectTcpip() => throw new NotImplementedException();

            public IChannelForwardedTcpip CreateChannelForwardedTcpip(uint remoteChannelNumber, uint remoteWindowSize, uint remoteChannelDataPacketSize)
                => throw new NotImplementedException();

            public void Dispose()
            {
            }

            public void OnDisconnecting()
            {
            }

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

            public WaitResult TryWait(WaitHandle waitHandle, TimeSpan timeout) => ChannelCloseFailure is { } channelCloseFailure ? throw channelCloseFailure : WaitResult.Success;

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
