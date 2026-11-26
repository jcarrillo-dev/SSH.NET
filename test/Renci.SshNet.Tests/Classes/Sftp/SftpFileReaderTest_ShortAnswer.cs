using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Common;
using Renci.SshNet.Sftp;

namespace Renci.SshNet.Tests.Classes.Sftp
{
    /// <summary>
    /// The reader of an SFTP file with an answer that brings less than its request asked for: whether the request for the
    /// rest fails, the wait for the next answer is cancelled or that answer fails, the answer that was got is neither lost
    /// nor left with the file data in it, and a read that is cancelled can be done again.
    /// </summary>
    [TestClass]
    public class SftpFileReaderTest_ShortAnswer
    {
        private const int ChunkSize = 1000;

        private static readonly byte[] Handle = [1, 2, 3, 4];

        private readonly List<byte[]> _arrays = [];

        [TestMethod]
        public void ReadAsync_TheRequestForTheRestFails_TheAnswerIsCleared()
        {
            var calls = 0;
            var sessionMock = Session((offset, count) =>
            {
                // The first answer brings 700 bytes of 1000; the request for the other 300 cannot be sent.
                if (++calls == 1)
                {
                    return Task.FromResult(Answer(700, 0x41));
                }

                throw new SshConnectionException("Client not connected.");
            });

            var reader = new SftpFileStream.SftpFileReader(Handle, sessionMock.Object, ChunkSize, position: 0, maxPendingReads: 1);

            _ = Assert.ThrowsExactly<SshConnectionException>(() => reader.ReadAsync(CancellationToken.None).GetAwaiter().GetResult());
            reader.Dispose();

            AssertEveryAnswerIsCleared();
        }

        [TestMethod]
        public void ReadAsync_TheWaitForTheNextAnswerIsCancelled_TheReadCanBeDoneAgain()
        {
            var next = new TaskCompletionSource<ReadOnlyMemoryOwner>();
            var sessionMock = Session((offset, count) => offset switch
            {
                0 => Task.FromResult(Answer(1000, 0x41)),

                // Where the file ends: 600 bytes, and the request after it is still in flight.
                1000 => Task.FromResult(Answer(600, 0x42)),
                _ => next.Task,
            });

            var reader = new SftpFileStream.SftpFileReader(Handle, sessionMock.Object, ChunkSize, position: 0, maxPendingReads: 10, fileSize: 1600);

            using (var first = reader.ReadAsync(CancellationToken.None).GetAwaiter().GetResult())
            {
                Assert.AreEqual(1000, first.Length);
            }

            using (var cancellation = new CancellationTokenSource())
            {
                var read = reader.ReadAsync(cancellation.Token);

                Assert.IsFalse(read.IsCompleted, "The read did not wait for the answer after the end of the file.");
                cancellation.Cancel();
                _ = Assert.Throws<OperationCanceledException>(() => read.GetAwaiter().GetResult());
            }

            // The answer after the end of the file says that it ends; the read that was cancelled is done again.
            next.SetResult(new ReadOnlyMemoryOwner(new System.Net.ArrayBuffer(0, usePool: true)));

            using (var again = reader.ReadAsync(CancellationToken.None).GetAwaiter().GetResult())
            {
                Assert.AreEqual(600, again.Length, "The data of the read that was cancelled was lost.");
                Assert.AreEqual(0x42, again.Span[0]);
            }

            using (var end = reader.ReadAsync(CancellationToken.None).GetAwaiter().GetResult())
            {
                Assert.IsTrue(end.IsEmpty);
            }

            reader.Dispose();

            AssertEveryAnswerIsCleared();
        }

        [TestMethod]
        public void ReadAsync_TheNextAnswerFails_TheAnswerIsCleared()
        {
            var next = new TaskCompletionSource<ReadOnlyMemoryOwner>();
            var sessionMock = Session((offset, count) => offset switch
            {
                0 => Task.FromResult(Answer(1000, 0x41)),
                1000 => Task.FromResult(Answer(600, 0x42)),
                _ => next.Task,
            });

            var reader = new SftpFileStream.SftpFileReader(Handle, sessionMock.Object, ChunkSize, position: 0, maxPendingReads: 10, fileSize: 1600);

            using (var first = reader.ReadAsync(CancellationToken.None).GetAwaiter().GetResult())
            {
                Assert.AreEqual(1000, first.Length);
            }

            var read = reader.ReadAsync(CancellationToken.None);
            next.SetException(new SshException("Channel was closed."));

            _ = Assert.ThrowsExactly<SshException>(() => read.GetAwaiter().GetResult());
            reader.Dispose();

            AssertEveryAnswerIsCleared();
        }

        private Mock<ISftpSession> Session(Func<ulong, uint, Task<ReadOnlyMemoryOwner>> read)
        {
            var sessionMock = new Mock<ISftpSession>(MockBehavior.Strict);

            sessionMock.Setup(s => s.RequestReadAsync(Handle, It.IsAny<ulong>(), It.IsAny<uint>(), It.IsAny<CancellationToken>()))
                       .Returns<byte[], ulong, uint, CancellationToken>((_, offset, count, _) => read(offset, count));

            return sessionMock;
        }

        // An answer with the data of the file, in an array of the pool that is kept to check it afterwards.
        private ReadOnlyMemoryOwner Answer(int length, byte value)
        {
            var buffer = new System.Net.ArrayBuffer(length, usePool: true);
            buffer.AvailableSpan.Slice(0, length).Fill(value);
            buffer.Commit(length);
            _arrays.Add(buffer.DangerousGetUnderlyingBuffer());
            return new ReadOnlyMemoryOwner(buffer);
        }

        private void AssertEveryAnswerIsCleared()
        {
            foreach (var array in _arrays)
            {
                Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept((byte)0), "An answer with the data of the file was not cleared.");
            }
        }
    }
}
