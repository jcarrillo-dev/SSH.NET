using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Common;
using Renci.SshNet.Sftp;

namespace Renci.SshNet.Tests.Classes.Sftp
{
    [TestClass]
    public class SftpFileStreamTest
    {
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task BadFileMode_ThrowsArgumentOutOfRangeException(bool isAsync)
        {
            ArgumentOutOfRangeException ex;

            if (isAsync)
            {
                ex = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                    SftpFileStream.OpenAsync(new Mock<ISftpSession>().Object, "file.txt", mode: 0, FileAccess.Read, bufferSize: 1024, CancellationToken.None));
            }
            else
            {
                ex = Assert.Throws<ArgumentOutOfRangeException>(() =>
                    SftpFileStream.Open(new Mock<ISftpSession>().Object, "file.txt", mode: 0, FileAccess.Read, bufferSize: 1024));
            }

            Assert.AreEqual("mode", ex.ParamName);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task BadFileAccess_ThrowsArgumentOutOfRangeException(bool isAsync)
        {
            ArgumentOutOfRangeException ex;

            if (isAsync)
            {
                ex = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                    SftpFileStream.OpenAsync(new Mock<ISftpSession>().Object, "file.txt", FileMode.Open, access: 0, bufferSize: 1024, CancellationToken.None));
            }
            else
            {
                ex = Assert.Throws<ArgumentOutOfRangeException>(() =>
                    SftpFileStream.Open(new Mock<ISftpSession>().Object, "file.txt", FileMode.Open, access: 0, bufferSize: 1024));
            }

            Assert.AreEqual("access", ex.ParamName);
        }

        [TestMethod]
        [DataRow(FileMode.Append, FileAccess.Read, false)]
        [DataRow(FileMode.Append, FileAccess.Read, true)]
        [DataRow(FileMode.Append, FileAccess.ReadWrite, false)]
        [DataRow(FileMode.Append, FileAccess.ReadWrite, true)]
        [DataRow(FileMode.Create, FileAccess.Read, false)]
        [DataRow(FileMode.Create, FileAccess.Read, true)]
        [DataRow(FileMode.CreateNew, FileAccess.Read, false)]
        [DataRow(FileMode.CreateNew, FileAccess.Read, true)]
        [DataRow(FileMode.Truncate, FileAccess.Read, false)]
        [DataRow(FileMode.Truncate, FileAccess.Read, true)]
        public async Task InvalidModeAccessCombination_ThrowsArgumentException(FileMode mode, FileAccess access, bool isAsync)
        {
            ArgumentException ex;

            if (isAsync)
            {
                ex = await Assert.ThrowsAsync<ArgumentException>(() =>
                    SftpFileStream.OpenAsync(new Mock<ISftpSession>().Object, "file.txt", mode, access, bufferSize: 1024, CancellationToken.None));
            }
            else
            {
                ex = Assert.Throws<ArgumentException>(() =>
                    SftpFileStream.Open(new Mock<ISftpSession>().Object, "file.txt", mode, access, bufferSize: 1024));
            }

            Assert.AreEqual("access", ex.ParamName);
        }

        [TestMethod]
        public void ReadWithWriteAccess_ThrowsNotSupportedException()
        {
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);

            SetupRemoteSize(sessionMock, 128);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Create, FileAccess.Write, bufferSize: 1024);

            Assert.IsFalse(s.CanRead);

            Assert.Throws<NotSupportedException>(() => _ = s.Read(new byte[4], 0, 4));
            Assert.Throws<NotSupportedException>(() => _ = s.ReadByte());
            Assert.Throws<NotSupportedException>(() => _ = s.ReadAsync(new byte[4], 0, 4).GetAwaiter().GetResult());
            Assert.Throws<NotSupportedException>(() => _ = s.EndRead(s.BeginRead(new byte[4], 0, 4, null, null)));
#if NET
            Assert.Throws<NotSupportedException>(() => _ = s.Read(new byte[4]));
            Assert.Throws<NotSupportedException>(() => _ = s.ReadAsync(new byte[4]).AsTask().GetAwaiter().GetResult());
#endif
            Assert.Throws<NotSupportedException>(() => s.CopyTo(Stream.Null));
            Assert.Throws<NotSupportedException>(() => s.CopyToAsync(Stream.Null).GetAwaiter().GetResult());
        }

        [TestMethod]
        public void WriteWithReadAccess_ThrowsNotSupportedException()
        {
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Open, FileAccess.Read, bufferSize: 1024);

            Assert.IsFalse(s.CanWrite);

            Assert.Throws<NotSupportedException>(() => s.Write(new byte[4], 0, 4));
            Assert.Throws<NotSupportedException>(() => s.WriteByte(0xf));
            Assert.Throws<NotSupportedException>(() => s.WriteAsync(new byte[4], 0, 4).GetAwaiter().GetResult());
            Assert.Throws<NotSupportedException>(() => s.EndWrite(s.BeginWrite(new byte[4], 0, 4, null, null)));
#if NET
            Assert.Throws<NotSupportedException>(() => s.Write(new byte[4]));
            Assert.Throws<NotSupportedException>(() => s.WriteAsync(new byte[4]).AsTask().GetAwaiter().GetResult());
#endif
            Assert.Throws<NotSupportedException>(() => s.SetLength(1024));
        }

        [TestMethod]
        [DataRow(-1, SeekOrigin.Begin)]
        [DataRow(-1, SeekOrigin.Current)]
        [DataRow(-1000, SeekOrigin.End)]
        public void SeekBeforeBeginning_ThrowsIOException(long offset, SeekOrigin origin)
        {
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalReadLength(It.IsAny<uint>())).Returns<uint>(x => x);
            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);

            SetupRemoteSize(sessionMock, 128);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Open, FileAccess.Read, bufferSize: 1024);

            Assert.Throws<IOException>(() => s.Seek(offset, origin));
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task Flush_ClearsTheSentBytesFromTheWriteBuffer(bool isAsync)
        {
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Create, FileAccess.Write, bufferSize: 1024);
            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-content-of-a-local-file");

            s.Write(secret, 0, secret.Length);

            CollectionAssert.AreEqual(secret, NonZeroBytesOfWriteBuffer(s));

            if (isAsync)
            {
                await s.FlushAsync();
            }
            else
            {
                s.Flush();
            }

            Assert.AreEqual(0, NonZeroBytesOfWriteBuffer(s).Length, "The sent bytes are still in the write buffer.");
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task Dispose_ClearsTheBytesWrittenButNotSent(bool isAsync)
        {
            var sessionMock = new Mock<ISftpSession>();
            var isOpen = true;

            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(() => isOpen);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Create, FileAccess.Write, bufferSize: 1024);
            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-content-of-a-local-file");

            s.Write(secret, 0, secret.Length);

            // The channel was closed: Dispose cannot send what was written.
            isOpen = false;

            if (isAsync)
            {
                await s.DisposeAsync();
            }
            else
            {
                s.Dispose();
            }

            Assert.AreEqual(0, NonZeroBytesOfWriteBuffer(s).Length, "The bytes that were never sent are still in the write buffer after Dispose.");
        }

        [TestMethod]
        public void Dispose_ReadAheadAnsweredAfterwards_ClearsAndReturnsItsBuffer()
        {
            var sessionMock = new Mock<ISftpSession>();
            var lateAnswer = new TaskCompletionSource<ReadOnlyMemoryOwner>();

            sessionMock.Setup(s => s.CalculateOptimalReadLength(It.IsAny<uint>())).Returns<uint>(x => x);
            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);
            sessionMock.Setup(s => s.RequestReadAsync(It.IsAny<byte[]>(), It.IsAny<ulong>(), It.IsAny<uint>(), It.IsAny<CancellationToken>()))
                       .Returns<byte[], ulong, uint, CancellationToken>((_, offset, count, _) => offset < 2 * count
                           ? Task.FromResult(CreateOwner(new byte[count]))
                           : lateAnswer.Task);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Open, FileAccess.Read, bufferSize: 1024);

            // The second read sends a read-ahead request that is not answered yet when the stream is disposed.
            Assert.AreEqual(1024, s.Read(new byte[1024], 0, 1024));
            Assert.AreEqual(1024, s.Read(new byte[1024], 0, 1024));
            s.Dispose();

            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-content-of-a-remote-file");
            var owner = CreateOwner(secret);
            var rentedArray = ((System.Net.ArrayBuffer)typeof(ReadOnlyMemoryOwner).GetField("_buffer", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance).GetValue(owner)).DangerousGetUnderlyingBuffer();

            lateAnswer.SetResult(owner);

            Assert.IsTrue(SpinWait.SpinUntil(() => rentedArray.AsSpan().IndexOfAnyExcept((byte)0) < 0, TimeSpan.FromSeconds(5)), "The answer that arrived after Dispose was left with the file data in it.");
        }

        [TestMethod]
        public void Read_AnswerWithMoreThanWasAskedFor_Throws()
        {
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalReadLength(It.IsAny<uint>())).Returns<uint>(x => x);
            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);
            sessionMock.Setup(s => s.RequestReadAsync(It.IsAny<byte[]>(), It.IsAny<ulong>(), It.IsAny<uint>(), It.IsAny<CancellationToken>()))
                       .Returns<byte[], ulong, uint, CancellationToken>((_, _, count, _) => Task.FromResult(CreateOwner(new byte[count + 10])));

            SetupRemoteSize(sessionMock, 4096);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Open, FileAccess.Read, bufferSize: 1024);

            var ex = Assert.ThrowsExactly<SshException>(() => s.Read(new byte[100], 0, 100));

            Assert.AreEqual("The server returned more data than was requested.", ex.Message);
        }

        private static ReadOnlyMemoryOwner CreateOwner(byte[] content)
        {
            var buffer = new System.Net.ArrayBuffer(content.Length, usePool: true);
            content.CopyTo(buffer.AvailableSpan);
            buffer.Commit(content.Length);
            return new ReadOnlyMemoryOwner(buffer);
        }

#if NET
        // What is written to the file waits in this buffer until it is sent: if the garbage collector moved the array,
        // the old copy would stay in the memory it leaves behind, out of reach of any clearing.
        [TestMethod]
        public void WriteBuffer_IsPinned()
        {
            var witness = Renci.SshNet.Tests.Common.PinnedArrayAssert.CreateWitness();
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Create, FileAccess.Write, bufferSize: 1024);
            var writeBuffer = (System.Net.ArrayBuffer)typeof(SftpFileStream).GetField("_writeBuffer", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance).GetValue(s);

            Renci.SshNet.Tests.Common.PinnedArrayAssert.IsPinned(writeBuffer.DangerousGetUnderlyingBuffer(), witness, "The write buffer is not pinned.");
        }
#endif

        private static byte[] NonZeroBytesOfWriteBuffer(SftpFileStream stream)
        {
            var writeBuffer = (System.Net.ArrayBuffer)typeof(SftpFileStream).GetField("_writeBuffer", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance).GetValue(stream);
            return Array.FindAll(writeBuffer.DangerousGetUnderlyingBuffer(), b => b != 0);
        }

        private static void SetupRemoteSize(Mock<ISftpSession> sessionMock, long size)
        {
            sessionMock.Setup(s => s.RequestFStat(It.IsAny<byte[]>())).Returns(new SftpFileAttributes(
                default, default, size: size, default, default, default, default
                ));
        }

        // Operations which should cause writes to be flushed because they depend on
        // the remote file being up to date.
        // Most of these are already implicitly covered by integration tests and may
        // not be so valuable here.
        [TestMethod]
        public void Flush_SendsBufferedWrites()
        {
            TestSendsBufferedWrites(s => s.Flush());
        }

        [TestMethod]
        public void Read_SendsBufferedWrites()
        {
            TestSendsBufferedWrites(s => _ = s.Read(new byte[16], 0, 16));
        }

        [TestMethod]
        public void Seek_SendsBufferedWrites()
        {
            TestSendsBufferedWrites(s => _ = s.Seek(-1, SeekOrigin.Current));
        }

        [TestMethod]
        public void SetPosition_SendsBufferedWrites()
        {
            TestSendsBufferedWrites(s => s.Position++);
        }

        [TestMethod]
        public void SetLength_SendsBufferedWrites()
        {
            TestSendsBufferedWrites(s => s.SetLength(256));
        }

        [TestMethod]
        public void GetLength_SendsBufferedWrites()
        {
            TestSendsBufferedWrites(s => _ = s.Length);
        }

        [TestMethod]
        public void Dispose_SendsBufferedWrites()
        {
            TestSendsBufferedWrites(s => s.Dispose());
        }

        private void TestSendsBufferedWrites(Action<SftpFileStream> flushAction)
        {
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalReadLength(It.IsAny<uint>())).Returns<uint>(x => x);
            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);
            sessionMock
                .Setup(s => s.RequestReadAsync(It.IsAny<byte[]>(), It.IsAny<ulong>(), It.IsAny<uint>(), It.IsAny<CancellationToken>()))
                .Returns<byte[], ulong, uint, CancellationToken>((_, _, _, _) => Task.FromResult(new ReadOnlyMemoryOwner(new(0, usePool: true))));

            // The sent bytes are copied when they are sent: the stream clears them from its write buffer afterwards.
            byte[] sentData = null;
            sessionMock
                .Setup(s => s.RequestWrite(It.IsAny<byte[]>(), It.IsAny<ulong>(), It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<int>(), It.IsAny<AutoResetEvent>()))
                .Callback<byte[], ulong, byte[], int, int, AutoResetEvent>((_, _, data, offset, length, _) => sentData = data.AsSpan(offset, length).ToArray());

            SetupRemoteSize(sessionMock, 0);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.OpenOrCreate, FileAccess.ReadWrite, bufferSize: 1024);

            // Buffer some data
            byte[] newData = "Some new bytes"u8.ToArray();
            s.Write(newData, 0, newData.Length);

            byte[] newData2 = "Some more bytes"u8.ToArray();
            s.Write(newData2, 0, newData2.Length);

            // The written data does not exceed bufferSize so we do not expect
            // it to have been sent.
            sessionMock.Verify(s => s.RequestWrite(
                It.IsAny<byte[]>(),
                It.IsAny<ulong>(),
                It.IsAny<byte[]>(),
                It.IsAny<int>(),
                It.IsAny<int>(),
                It.IsAny<AutoResetEvent>()),
                Times.Never);

            // Whatever is called here should trigger the bytes to be sent
            flushAction(s);

            VerifyRequestWrite(sessionMock, sentData, newData.Concat(newData2), serverOffset: 0);
        }

        [TestMethod]
        public void Dispose()
        {
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(s => s.IsOpen).Returns(true);

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Create, FileAccess.ReadWrite, bufferSize: 1024);

            Assert.IsTrue(s.CanRead);
            Assert.IsTrue(s.CanWrite);

            s.Dispose();
            sessionMock.Verify(p => p.RequestClose(It.IsAny<byte[]>()), Times.Once);

            Assert.IsFalse(s.CanRead);
            Assert.IsFalse(s.CanSeek);
            Assert.IsFalse(s.CanWrite);

            Assert.Throws<ObjectDisposedException>(() => s.Read(new byte[16], 0, 16));
            Assert.Throws<ObjectDisposedException>(() => s.ReadByte());
            Assert.Throws<ObjectDisposedException>(() => s.Write(new byte[16], 0, 16));
            Assert.Throws<ObjectDisposedException>(() => s.WriteByte(0xf));
            Assert.Throws<ObjectDisposedException>(() => s.CopyTo(Stream.Null));
            Assert.Throws<ObjectDisposedException>(s.Flush);
            Assert.Throws<ObjectDisposedException>(() => s.Seek(0, SeekOrigin.Begin));
            Assert.Throws<ObjectDisposedException>(() => s.SetLength(128));
            Assert.Throws<ObjectDisposedException>(() => _ = s.Length);

            // Test no-op second dispose
            s.Dispose();
            sessionMock.Verify(p => p.RequestClose(It.IsAny<byte[]>()), Times.Once);
        }

        [TestMethod]
        public void FstatFailure_DisablesSeek()
        {
            TestFstatFailure(fstat => fstat.Throws<SftpPermissionDeniedException>());
        }

        [TestMethod]
        public void FstatSizeNotReturned_DisablesSeek()
        {
            TestFstatFailure(fstat => fstat.Returns(SftpFileAttributes.FromBytes([0, 0, 0, 0])));
        }

        private void TestFstatFailure(Action<Moq.Language.Flow.ISetup<ISftpSession, SftpFileAttributes>> fstatSetup)
        {
            var sessionMock = new Mock<ISftpSession>();

            sessionMock.Setup(s => s.CalculateOptimalReadLength(It.IsAny<uint>())).Returns<uint>(x => x);
            sessionMock.Setup(s => s.CalculateOptimalWriteLength(It.IsAny<uint>(), It.IsAny<byte[]>())).Returns<uint, byte[]>((x, _) => x);
            sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            sessionMock.Setup(s => s.IsOpen).Returns(true);
            sessionMock
                .Setup(s => s.RequestReadAsync(It.IsAny<byte[]>(), It.IsAny<ulong>(), It.IsAny<uint>(), It.IsAny<CancellationToken>()))
                .Returns<byte[], ulong, uint, CancellationToken>((_, _, _, _) => Task.FromResult(new ReadOnlyMemoryOwner(new(0, usePool: true))));

            fstatSetup(sessionMock.Setup(s => s.RequestFStat(It.IsAny<byte[]>())));

            var s = SftpFileStream.Open(sessionMock.Object, "file.txt", FileMode.Open, FileAccess.ReadWrite, bufferSize: 1024);

            Assert.IsFalse(s.CanSeek);
            Assert.IsTrue(s.CanRead);
            Assert.IsTrue(s.CanWrite);

            Assert.Throws<NotSupportedException>(() => s.Position);
            Assert.Throws<NotSupportedException>(() => s.Length);
            Assert.Throws<NotSupportedException>(() => s.Seek(0, SeekOrigin.Begin));
            Assert.Throws<NotSupportedException>(() => s.SetLength(1024));

            // Reads and writes still succeed.
            _ = s.Read(new byte[16], 0, 16);
            s.Write(new byte[16], 0, 16);
            s.Flush();
        }

        private static void VerifyRequestWrite(Mock<ISftpSession> sessionMock, byte[] sentData, byte[] newData, int serverOffset)
        {
            sessionMock.Verify(s => s.RequestWrite(
                /* handle: */         It.IsAny<byte[]>(),
                /* serverOffset: */   (ulong)serverOffset,
                /* data: */           It.IsAny<byte[]>(),
                /* offset: */         It.IsAny<int>(),
                /* length: */         newData.Length,
                /* wait: */           It.IsAny<AutoResetEvent>()),
                Times.Once);

            CollectionAssert.AreEqual(newData, sentData);
        }
    }
}
