using System;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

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
    /// The buffer where the SFTP session assembles the packets that arrive split over several SSH messages lives
    /// as long as the session: what was read from a file must not stay in it, nor in the arrays it abandons.
    /// </summary>
    [TestClass]
    public class SftpSessionTest_DataReceived_ClearsItsBuffer
    {
        private const uint ProtocolVersion = 3;

        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelSessionMock;
        private SftpSession _sftpSession;
        private byte[] _initialArray;
#if NET
        private byte[] _witness;
#endif

        [TestInitialize]
        public void Setup()
        {
#if NET
            _witness = PinnedArrayAssert.CreateWitness();
#endif

            _sessionMock = new Mock<ISession>();
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _channelSessionMock = new Mock<IChannelSession>();
            _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelSessionMock.Object);
            _channelSessionMock.Setup(p => p.SendSubsystemRequest("sftp")).Returns(true);
            _channelSessionMock.Setup(p => p.IsOpen).Returns(true);

            var sent = 0;
            _channelSessionMock.Setup(p => p.SendData(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>()))
                               .Callback(() =>
                               {
                                   // The version exchange and the request of the working directory of SftpSession.Connect().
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

            _sftpSession = new SftpSession(_sessionMock.Object, 5000, Encoding.UTF8, new SftpResponseFactory());
            _sftpSession.Connect();

            _initialArray = BufferArray();
        }

        [TestCleanup]
        public void Cleanup()
        {
            _sftpSession?.Dispose();
        }

        [TestMethod]
        public void PacketsSplitOverSeveralMessages_LeaveNothingInTheBuffer()
        {
            // The requests get the ids 2 and 3 (1 was the working directory).
            var readA = _sftpSession.RequestReadAsync(new byte[] { 1 }, 0, 20000, CancellationToken.None);
            var readB = _sftpSession.RequestReadAsync(new byte[] { 1 }, 20000, 20000, CancellationToken.None);
            var dataA = FileData(20000, (byte)'A');
            var dataB = FileData(20000, (byte)'B');
            var responseA = DataResponse(2, dataA);
            var responseB = DataResponse(3, dataB);

            // The start of A is buffered; then the rest of A arrives with the start of B, and A is read out of the
            // buffer; the rest of B does not fit behind what is buffered, which is shifted down to make room.
            Receive(responseA.AsSpan(0, 100).ToArray());
            Receive(Concat(responseA.AsSpan(100), responseB.AsSpan(0, 5000)));
            Receive(responseB.AsSpan(5000).ToArray());

            using (var ownerA = Result(readA))
            using (var ownerB = Result(readB))
            {
                CollectionAssert.AreEqual(dataA, ownerA.Span.ToArray());
                CollectionAssert.AreEqual(dataB, ownerB.Span.ToArray());
            }

            Assert.AreSame(_initialArray, BufferArray(), "The buffer was not expected to grow in this test.");
            Assert.AreEqual(0, CountNonZero(_initialArray), "The buffer still holds bytes of the packets that were read out of it.");
        }

        [TestMethod]
        public void PacketLargerThanTheBuffer_LeavesNothingInTheAbandonedArray()
        {
            var read = _sftpSession.RequestReadAsync(new byte[] { 1 }, 0, 40000, CancellationToken.None);
            var data = FileData(40000, (byte)'C');
            var response = DataResponse(2, data);

            // The start is buffered and the rest does not fit: the buffer grows and the old array is abandoned.
            Receive(response.AsSpan(0, 100).ToArray());
            Receive(response.AsSpan(100).ToArray());

            using (var owner = Result(read))
            {
                CollectionAssert.AreEqual(data, owner.Span.ToArray());
            }

            Assert.AreNotSame(_initialArray, BufferArray(), "The buffer was expected to grow in this test.");
            Assert.AreEqual(0, CountNonZero(_initialArray), "The abandoned array still holds the start of the packet.");
            Assert.AreEqual(0, CountNonZero(BufferArray()), "The buffer still holds bytes of the packet that was read out of it.");
        }

        // The message listener thread read the event handler of the channel before the disposal removed it (here, the
        // handler of the session itself), and delivers the rest of a packet only after the disposal: it does not enter the
        // buffer, which the disposal cleared.
        [TestMethod]
        public void DataDeliveredAfterDispose_DoesNotEnterTheBuffer()
        {
            var dataReceived = (EventHandler<ChannelDataEventArgs>)Delegate.CreateDelegate(
                typeof(EventHandler<ChannelDataEventArgs>),
                _sftpSession,
                typeof(SubsystemSession).GetMethod("Channel_DataReceived", BindingFlags.NonPublic | BindingFlags.Instance));
            var response = DataResponse(2, FileData(20000, (byte)'D'));

            Receive(response.AsSpan(0, 100).ToArray());
            Assert.AreNotEqual(0, CountNonZero(BufferArray()), "The start of the packet was expected in the buffer.");

            _sftpSession.Dispose();
            Assert.AreEqual(0, CountNonZero(BufferArray()), "The disposal did not clear the start of the packet.");

            dataReceived(_channelSessionMock.Object, new ChannelDataEventArgs(0, new ArraySegment<byte>(response, 100, 5000)));

            Assert.AreEqual(0, CountNonZero(BufferArray()), "What arrived after the disposal entered the buffer.");
        }

#if NET
        // The packets with what is read from a file are assembled in this buffer: if the garbage collector moved the
        // array, the old copy would stay in the memory it leaves behind, out of reach of any clearing.
        [TestMethod]
        public void Buffer_IsPinned()
        {
            PinnedArrayAssert.IsPinned(_initialArray, _witness, "The buffer is not pinned.");
        }

        [TestMethod]
        public void PacketLargerThanTheBuffer_GrownBufferIsPinned()
        {
            var read = _sftpSession.RequestReadAsync(new byte[] { 1 }, 0, 40000, CancellationToken.None);
            var response = DataResponse(2, FileData(40000, (byte)'C'));

            Receive(response.AsSpan(0, 100).ToArray());
            Receive(response.AsSpan(100).ToArray());

            using (var owner = Result(read))
            {
                Assert.AreEqual(40000, owner.Length);
            }

            Assert.AreNotSame(_initialArray, BufferArray(), "The buffer was expected to grow in this test.");
            PinnedArrayAssert.IsPinned(BufferArray(), _witness, "The array of the buffer after it grew is not pinned.");
        }

        [TestMethod]
        public void RequestReadAsync_TheArrayOfTheAnswerIsPinned()
        {
            var read = _sftpSession.RequestReadAsync(new byte[] { 1 }, 0, 20000, CancellationToken.None);

            Receive(DataResponse(2, FileData(20000, (byte)'D')));

            using (var owner = Result(read))
            {
                Assert.IsTrue(System.Runtime.InteropServices.MemoryMarshal.TryGetArray<byte>(((System.Buffers.IMemoryOwner<byte>)owner).Memory, out var segment));
                PinnedArrayAssert.IsPinned(segment.Array, _witness, "The array with the bytes read from the file is not pinned.");
            }
        }
#endif

        private void Receive(byte[] data)
        {
            _channelSessionMock.Raise(c => c.DataReceived += null, new ChannelDataEventArgs(0, data));
        }

        private static ReadOnlyMemoryOwner Result(Task<ReadOnlyMemoryOwner> read)
        {
            Assert.IsTrue(read.Wait(TimeSpan.FromSeconds(10)), "The read request was not answered.");
            return read.Result;
        }

        private static byte[] FileData(int length, byte value)
        {
            var data = new byte[length];
            data.AsSpan().Fill(value);
            return data;
        }

        private static byte[] DataResponse(uint responseId, byte[] data)
        {
            return new SftpDataResponseBuilder().WithProtocolVersion(ProtocolVersion)
                                                .WithResponseId(responseId)
                                                .WithData(data)
                                                .Build()
                                                .GetBytes();
        }

        private static byte[] Concat(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
        {
            var result = new byte[first.Length + second.Length];
            first.CopyTo(result);
            second.CopyTo(result.AsSpan(first.Length));
            return result;
        }

        private static int CountNonZero(byte[] array)
        {
            return array.Length - array.AsSpan().Count((byte)0);
        }

        private byte[] BufferArray()
        {
            var buffer = (System.Net.ArrayBuffer)typeof(SftpSession).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(_sftpSession);
            return buffer.DangerousGetUnderlyingBuffer();
        }
    }
}
