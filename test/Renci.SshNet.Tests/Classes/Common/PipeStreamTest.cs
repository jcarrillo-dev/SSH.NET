using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

#if NETFRAMEWORK
using Renci.SshNet.Abstractions;
#endif
using Renci.SshNet.Common;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes.Common
{
    [TestClass]
    public class PipeStreamTest : TestBase
    {
        [TestMethod]
        public void Test_PipeStream_Write_Read_Buffer()
        {
            var testBuffer = new byte[1024];
            new Random().NextBytes(testBuffer);

            var outputBuffer = new byte[1024];

            using (var stream = new PipeStream())
            {
                stream.Write(testBuffer, 0, 512);

                Assert.AreEqual(512, stream.Length);

                Assert.AreEqual(128, stream.Read(outputBuffer, 64, 128));

                Assert.AreEqual(384, stream.Length);

                CollectionAssert.AreEqual(new byte[64].Concat(testBuffer.Take(128)).Concat(new byte[832]), outputBuffer);
            }
        }

        [TestMethod]
        public void Read_ClearsTheReadBytesFromTheBuffer()
        {
            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-output-of-a-command");
            var destination = new byte[secret.Length];

            using (var stream = new PipeStream())
            {
                stream.Write(secret, 0, secret.Length);

                Assert.AreEqual(10, stream.Read(destination, 0, 10));
                CollectionAssert.AreEqual(secret.AsSpan(10).ToArray(), NonZeroBytesOfBuffer(stream), "Only the unread bytes may remain in the buffer.");

                Assert.AreEqual(secret.Length - 10, stream.Read(destination, 10, destination.Length - 10));
                CollectionAssert.AreEqual(secret, destination);
                Assert.AreEqual(0, NonZeroBytesOfBuffer(stream).Length, "The read bytes are still in the buffer.");
            }
        }

        [TestMethod]
        public async Task ReadAsync_DataAvailable_ClearsTheReadBytesFromTheBuffer()
        {
            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-output-of-a-command");
            var destination = new byte[secret.Length];

            using (var stream = new PipeStream())
            {
                stream.Write(secret, 0, secret.Length);

                // With data available the read completes without waiting, on a path of its own.
                var read = stream.ReadAsync(destination, 0, 10, CancellationToken.None);

                Assert.IsTrue(read.IsCompleted);
                Assert.AreEqual(10, await read);
                CollectionAssert.AreEqual(secret.AsSpan(10).ToArray(), NonZeroBytesOfBuffer(stream), "Only the unread bytes may remain in the buffer.");

                read = stream.ReadAsync(destination, 10, destination.Length - 10, CancellationToken.None);

                Assert.IsTrue(read.IsCompleted);
                Assert.AreEqual(secret.Length - 10, await read);
                CollectionAssert.AreEqual(secret, destination);
                Assert.AreEqual(0, NonZeroBytesOfBuffer(stream).Length, "The read bytes are still in the buffer.");
            }
        }

#if NET
        [TestMethod]
        public async Task ReadAsync_Memory_DataAvailable_ClearsTheReadBytesFromTheBuffer()
        {
            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-output-of-a-command");
            var destination = new byte[secret.Length];

            using (var stream = new PipeStream())
            {
                stream.Write(secret, 0, secret.Length);

                var read = stream.ReadAsync(destination.AsMemory(0, 10));

                Assert.IsTrue(read.IsCompletedSuccessfully);
                Assert.AreEqual(10, await read);
                CollectionAssert.AreEqual(secret.AsSpan(10).ToArray(), NonZeroBytesOfBuffer(stream), "Only the unread bytes may remain in the buffer.");

                var readRest = stream.ReadAsync(destination.AsMemory(10));

                Assert.IsTrue(readRest.IsCompletedSuccessfully);
                Assert.AreEqual(secret.Length - 10, await readRest);
                CollectionAssert.AreEqual(secret, destination);
                Assert.AreEqual(0, NonZeroBytesOfBuffer(stream).Length, "The read bytes are still in the buffer.");
            }
        }
#endif

        [TestMethod]
        public void Write_BufferShiftedOrGrown_LeavesNoStaleCopy()
        {
            var first = new byte[1000];
            first.AsSpan().Fill((byte)'A');
            var second = new byte[100];
            second.AsSpan().Fill((byte)'B');
            var third = new byte[4000];
            third.AsSpan().Fill((byte)'C');

            using (var stream = new PipeStream())
            {
                var initialArray = Buffer(stream).DangerousGetUnderlyingBuffer();

                // The unread bytes are shifted down to make room for the second block...
                stream.Write(first, 0, first.Length);
                Assert.AreEqual(990, stream.Read(new byte[990], 0, 990));
                stream.Write(second, 0, second.Length);

                Assert.AreSame(initialArray, Buffer(stream).DangerousGetUnderlyingBuffer());
                Assert.AreEqual(10 + second.Length, NonZeroBytesOfBuffer(stream).Length, "The bytes vacated by shifting still hold a copy.");

                // ... and the third block does not fit: the buffer grows and the old array is abandoned.
                stream.Write(third, 0, third.Length);

                Assert.AreNotSame(initialArray, Buffer(stream).DangerousGetUnderlyingBuffer());
                Assert.IsTrue(initialArray.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The abandoned array still holds a copy.");
                Assert.AreEqual(10 + second.Length + third.Length, NonZeroBytesOfBuffer(stream).Length);
            }
        }

#if NET
        // What a command prints waits in this buffer until it is read: if the garbage collector moved the array, the
        // old copy would stay in the memory it leaves behind, out of reach of any clearing.
        [TestMethod]
        public void Buffer_IsPinned()
        {
            var witness = PinnedArrayAssert.CreateWitness();

            using (var stream = new PipeStream())
            {
                PinnedArrayAssert.IsPinned(Buffer(stream).DangerousGetUnderlyingBuffer(), witness, "The buffer is not pinned.");
            }
        }

        [TestMethod]
        public void Write_BufferGrown_IsPinned()
        {
            var witness = PinnedArrayAssert.CreateWitness();

            using (var stream = new PipeStream())
            {
                var initialArray = Buffer(stream).DangerousGetUnderlyingBuffer();

                stream.Write(new byte[5000], 0, 5000);

                Assert.AreNotSame(initialArray, Buffer(stream).DangerousGetUnderlyingBuffer(), "The buffer was expected to grow in this test.");
                PinnedArrayAssert.IsPinned(Buffer(stream).DangerousGetUnderlyingBuffer(), witness, "The array of the buffer after it grew is not pinned.");
            }
        }
#endif

        [TestMethod]
        public void DisposeAndClear_ReturnsTheClearedArrayToThePool()
        {
            var stream = new PipeStream();
            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-output-of-a-command");

            stream.Write(secret, 0, secret.Length);

            var array = Buffer(stream).DangerousGetUnderlyingBuffer();

            stream.DisposeAndClear();

            Assert.IsTrue(array.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The array went back to the pool with the unread bytes in it.");
            Assert.AreEqual(0, Buffer(stream).DangerousGetUnderlyingBuffer().Length, "The stream still holds the array that it returned to the pool.");

            // The pool hands out the array that was returned last.
            var rented = PinnedArrayPool.Rent(array.Length);

            Assert.AreSame(array, rented, "The array was not returned to the pool.");

            PinnedArrayPool.Return(rented);

            // The stream stays usable: there is nothing left to read, and a second call returns nothing twice.
            Assert.AreEqual(0, stream.Length);
            Assert.AreEqual(0, ReadOfDisposed(stream));

            stream.DisposeAndClear();

            var rentedAgain = PinnedArrayPool.Rent(array.Length);
            var another = PinnedArrayPool.Rent(array.Length);

            Assert.AreNotSame(rentedAgain, another, "The same array was returned to the pool twice.");

            PinnedArrayPool.Return(another);
            PinnedArrayPool.Return(rentedAgain);
        }

        // A stream that was not disposed waits for data that never comes: the test fails then, instead of waiting forever.
        private static int ReadOfDisposed(PipeStream stream)
        {
            var read = Task.Run(() => stream.Read(new byte[16], 0, 16));
            if (!read.Wait(TimeSpan.FromSeconds(10)))
            {
                stream.Dispose();
                Assert.Fail("The stream was not disposed: a read waits for data.");
            }

            return read.Result;
        }

        [TestMethod]
        public void Write_BufferGrown_ReturnsTheClearedOldArrayToThePool()
        {
            using (var stream = new PipeStream())
            {
                var initialArray = Buffer(stream).DangerousGetUnderlyingBuffer();
                var secret = new byte[1000];
                secret.AsSpan().Fill((byte)'A');

                stream.Write(secret, 0, secret.Length);
                stream.Write(secret, 0, secret.Length);

                Assert.AreNotSame(initialArray, Buffer(stream).DangerousGetUnderlyingBuffer(), "The buffer was expected to grow in this test.");
                Assert.IsTrue(initialArray.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The old array went back to the pool with a copy of the bytes.");

                var rented = PinnedArrayPool.Rent(initialArray.Length);

                Assert.AreSame(initialArray, rented, "The old array was not returned to the pool.");

                PinnedArrayPool.Return(rented);

                var read = new byte[2000];
                Assert.AreEqual(2000, stream.Read(read, 0, read.Length));
                Assert.IsTrue(read.AsSpan().IndexOfAnyExcept((byte)'A') < 0);
            }
        }

        private static System.Net.ArrayBuffer Buffer(PipeStream stream)
        {
            return (System.Net.ArrayBuffer)typeof(PipeStream).GetField("_buffer", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance).GetValue(stream);
        }

        private static byte[] NonZeroBytesOfBuffer(PipeStream stream)
        {
            return Array.FindAll(Buffer(stream).DangerousGetUnderlyingBuffer(), b => b != 0);
        }

        [TestMethod]
        public void Test_PipeStream_Write_Read_Byte()
        {
            var testBuffer = new byte[1024];
            new Random().NextBytes(testBuffer);

            using (var stream = new PipeStream())
            {
                stream.Write(testBuffer, 0, testBuffer.Length);
                Assert.AreEqual(1024, stream.Length);
                Assert.AreEqual(testBuffer[0], stream.ReadByte());
                Assert.AreEqual(1023, stream.Length);
                Assert.AreEqual(testBuffer[1], stream.ReadByte());
                Assert.AreEqual(1022, stream.Length);
            }
        }

        [TestMethod]
        public void Read()
        {
            var target = new PipeStream();
            target.WriteByte(0x0a);
            target.WriteByte(0x0d);
            target.WriteByte(0x09);

            var readBuffer = new byte[2];
            var bytesRead = target.Read(readBuffer, 0, readBuffer.Length);
            Assert.AreEqual(2, bytesRead);
            Assert.AreEqual(0x0a, readBuffer[0]);
            Assert.AreEqual(0x0d, readBuffer[1]);

            var writeBuffer = new byte[] { 0x05, 0x03 };
            target.Write(writeBuffer, 0, writeBuffer.Length);

            readBuffer = new byte[4];
            bytesRead = target.Read(readBuffer, 0, readBuffer.Length);
            Assert.AreEqual(3, bytesRead);
            Assert.AreEqual(0x09, readBuffer[0]);
            Assert.AreEqual(0x05, readBuffer[1]);
            Assert.AreEqual(0x03, readBuffer[2]);
            Assert.AreEqual(0x00, readBuffer[3]);
        }

        [TestMethod]
        public async Task Read_NonEmptyArray_OnlyReturnsZeroAfterDispose()
        {
            // When there is no data available, a read should block,
            // but then unblock (and return 0) after disposal.

            var pipeStream = new PipeStream();

            Task<int> readTask = pipeStream.ReadAsync(new byte[16], 0, 16);

            await Task.Delay(50);

            Assert.IsFalse(readTask.IsCompleted);

            await pipeStream.DisposeAsync();

            Assert.AreEqual(0, await readTask);
        }

        [TestMethod]
        public async Task Read_EmptyArray_OnlyReturnsZeroAfterDispose()
        {
            // Similarly, zero byte reads should still block until after disposal.

            var pipeStream = new PipeStream();

            Task<int> readTask = pipeStream.ReadAsync(Array.Empty<byte>(), 0, 0);

            await Task.Delay(50);

            Assert.IsFalse(readTask.IsCompleted);

            await pipeStream.DisposeAsync();

            Assert.AreEqual(0, await readTask);
        }

        [TestMethod]
        public async Task Read_EmptyArray_OnlyReturnsZeroWhenDataAvailable()
        {
            // And zero byte reads should block but then return 0 once data
            // is available.

            var pipeStream = new PipeStream();

            Task<int> readTask = pipeStream.ReadAsync(Array.Empty<byte>(), 0, 0);

            await Task.Delay(50);

            Assert.IsFalse(readTask.IsCompleted);

            await pipeStream.WriteAsync(new byte[] { 1, 2, 3, 4 }, 0, 4);

            Assert.AreEqual(0, await readTask);
        }

#if NET
        [TestMethod]
        public async Task Read_EmptySpan_OnlyReturnsZeroWhenDataAvailable()
        {
            // And zero byte reads should block but then return 0 once data
            // is available (the span version).

            var pipeStream = new PipeStream();

            ValueTask<int> readTask = pipeStream.ReadAsync(Memory<byte>.Empty);

            await Task.Delay(50);

            Assert.IsFalse(readTask.IsCompleted);

            await pipeStream.WriteAsync(new byte[] { 1, 2, 3, 4 });

            Assert.AreEqual(0, await readTask);
        }
#endif

        [TestMethod]
        public async Task ReadAsync_DataAvailable_CompletesSynchronously()
        {
            var pipeStream = new PipeStream();

            pipeStream.Write(new byte[] { 1, 2, 3, 4 }, 0, 4);

            var readBuffer = new byte[3];

            Task<int> readTask = pipeStream.ReadAsync(readBuffer, 0, 3);

            Assert.IsTrue(readTask.IsCompleted);
            Assert.AreEqual(3, await readTask);
            CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, readBuffer);

            readTask = pipeStream.ReadAsync(readBuffer, 0, 3);

            Assert.IsTrue(readTask.IsCompleted);
            Assert.AreEqual(1, await readTask);
            Assert.AreEqual(4, readBuffer[0]);

            // No data left, so the next read should block.
            readTask = pipeStream.ReadAsync(readBuffer, 0, 3);

            await Task.Delay(50);

            Assert.IsFalse(readTask.IsCompleted);

            await pipeStream.WriteAsync(new byte[] { 5 }, 0, 1);

            Assert.AreEqual(1, await readTask);
            Assert.AreEqual(5, readBuffer[0]);
        }

        [TestMethod]
        public async Task ReadAsync_AfterDispose_CompletesSynchronously()
        {
            var pipeStream = new PipeStream();

            pipeStream.Write(new byte[] { 1, 2, 3, 4 }, 0, 4);

            pipeStream.Dispose();

            Task<int> readTask = pipeStream.ReadAsync(new byte[5], 0, 5);

            Assert.IsTrue(readTask.IsCompleted);
            Assert.AreEqual(4, await readTask);

            readTask = pipeStream.ReadAsync(new byte[5], 0, 5);

            Assert.IsTrue(readTask.IsCompleted);
            Assert.AreEqual(0, await readTask);
        }

        [TestMethod]
        public async Task ReadAsync_DataAvailable_CancelledToken_TaskIsCancelled()
        {
            var pipeStream = new PipeStream();

            pipeStream.Write(new byte[] { 1, 2, 3, 4 }, 0, 4);

            var token = new CancellationToken(canceled: true);

            Task<int> readTask = pipeStream.ReadAsync(new byte[4], 0, 4, token);

            Assert.IsTrue(readTask.IsCanceled);

            var ex = await Assert.ThrowsAsync<OperationCanceledException>(() => readTask);

            Assert.AreEqual(token, ex.CancellationToken);
            Assert.AreEqual(4, pipeStream.Length);
        }

#if NET
        [TestMethod]
        public async Task ReadAsync_Memory_DataAvailable_CompletesSynchronously()
        {
            var pipeStream = new PipeStream();

            pipeStream.Write(new byte[] { 1, 2, 3, 4 }, 0, 4);

            var readBuffer = new byte[3];

            ValueTask<int> readTask = pipeStream.ReadAsync(readBuffer.AsMemory());

            Assert.IsTrue(readTask.IsCompletedSuccessfully);
            Assert.AreEqual(3, await readTask);
            CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, readBuffer);

            ValueTask<int> readTask2 = pipeStream.ReadAsync(readBuffer.AsMemory());

            Assert.IsTrue(readTask2.IsCompletedSuccessfully);
            Assert.AreEqual(1, await readTask2);
            Assert.AreEqual(4, readBuffer[0]);

            // No data left, so the next read should block.
            ValueTask<int> readTask3 = pipeStream.ReadAsync(readBuffer.AsMemory());

            await Task.Delay(50);

            Assert.IsFalse(readTask3.IsCompleted);

            await pipeStream.WriteAsync(new byte[] { 5 });

            Assert.AreEqual(1, await readTask3);
            Assert.AreEqual(5, readBuffer[0]);
        }
#endif

        [TestMethod]
        public void Read_AfterDispose_StillWorks()
        {
            var pipeStream = new PipeStream();

            pipeStream.Write(new byte[] { 1, 2, 3, 4 }, 0, 4);

            pipeStream.Dispose();
#pragma warning disable S3966 // Objects should not be disposed more than once
            pipeStream.Dispose(); // Check that multiple Dispose is OK.
#pragma warning restore S3966 // Objects should not be disposed more than once

            Assert.IsTrue(pipeStream.CanRead);

            Assert.AreEqual(4, pipeStream.Read(new byte[5], 0, 5));
            Assert.AreEqual(0, pipeStream.Read(new byte[5], 0, 5));
        }

        [TestMethod]
        public void SeekShouldThrowNotSupportedException()
        {
            var target = new PipeStream();
            Assert.Throws<NotSupportedException>(() => target.Seek(offset: 0, SeekOrigin.Begin));
        }

        [TestMethod]
        public void SetLengthShouldThrowNotSupportedException()
        {
            var target = new PipeStream();
            Assert.Throws<NotSupportedException>(() => target.SetLength(1));
        }

        [TestMethod]
        public void WriteTest()
        {
            var target = new PipeStream();

            var writeBuffer = new byte[] { 0x0a, 0x05, 0x0d };
            target.Write(writeBuffer, 0, 2);

            writeBuffer = new byte[] { 0x02, 0x04, 0x03, 0x06, 0x09 };
            target.Write(writeBuffer, 1, 2);

            var readBuffer = new byte[6];
            var bytesRead = target.Read(readBuffer, 0, 4);

            Assert.AreEqual(4, bytesRead);
            Assert.AreEqual(0x0a, readBuffer[0]);
            Assert.AreEqual(0x05, readBuffer[1]);
            Assert.AreEqual(0x04, readBuffer[2]);
            Assert.AreEqual(0x03, readBuffer[3]);
            Assert.AreEqual(0x00, readBuffer[4]);
            Assert.AreEqual(0x00, readBuffer[5]);
        }

#if NET
        [TestMethod]
        public void WriteTest_Span()
        {
            var target = new PipeStream();

            var writeBuffer = new byte[] { 0x0a, 0x05, 0x0d };
            target.Write(writeBuffer.AsSpan(0, 2));

            writeBuffer = new byte[] { 0x02, 0x04, 0x03, 0x06, 0x09 };
            target.Write(writeBuffer.AsSpan(1, 2));

            var readBuffer = new byte[6];
            var bytesRead = target.Read(readBuffer.AsSpan(0, 4));

            Assert.AreEqual(4, bytesRead);
            Assert.AreEqual(0x0a, readBuffer[0]);
            Assert.AreEqual(0x05, readBuffer[1]);
            Assert.AreEqual(0x04, readBuffer[2]);
            Assert.AreEqual(0x03, readBuffer[3]);
            Assert.AreEqual(0x00, readBuffer[4]);
            Assert.AreEqual(0x00, readBuffer[5]);
        }
#endif

        [TestMethod]
        public void CanReadTest()
        {
            var target = new PipeStream();
            Assert.IsTrue(target.CanRead);
        }

        [TestMethod]
        public void CanSeekTest()
        {
            var target = new PipeStream();
            Assert.IsFalse(target.CanSeek);
        }

        [TestMethod]
        public void CanWriteTest()
        {
            var target = new PipeStream();
            Assert.IsTrue(target.CanWrite);
            target.Dispose();
            Assert.IsFalse(target.CanWrite);
        }

        [TestMethod]
        public void LengthTest()
        {
            var target = new PipeStream();
            Assert.AreEqual(0L, target.Length);
            target.Write(new byte[] { 0x0a, 0x05, 0x0d }, 0, 2);
            Assert.AreEqual(2L, target.Length);
            target.WriteByte(0x0a);
            Assert.AreEqual(3L, target.Length);
            _ = target.Read(new byte[2], 0, 2);
            Assert.AreEqual(1L, target.Length);
            _ = target.ReadByte();
            Assert.AreEqual(0L, target.Length);
        }

        [TestMethod]
        public void Position_GetterAlwaysReturnsZero()
        {
            var target = new PipeStream();

            Assert.AreEqual(0, target.Position);
            target.WriteByte(0x0a);
            Assert.AreEqual(0, target.Position);
            _ = target.ReadByte();
            Assert.AreEqual(0, target.Position);
        }

        [TestMethod]
        public void Position_SetterAlwaysThrowsNotSupportedException()
        {
            var target = new PipeStream();
            Assert.Throws<NotSupportedException>(() => target.Position = 0);
        }
    }
}
