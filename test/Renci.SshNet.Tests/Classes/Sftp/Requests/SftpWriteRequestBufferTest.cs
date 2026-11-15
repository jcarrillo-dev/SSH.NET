using System;
using System.Reflection;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Sftp.Requests;

namespace Renci.SshNet.Tests.Classes.Sftp.Requests
{
    [TestClass]
    public class SftpWriteRequestBufferTest
    {
        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void Dispose_ClearsTheDataOfTheLastAndOfEarlierRequests(bool usePool)
        {
            var handle = new byte[] { 1, 2, 3, 4 };
            var longData = new byte[1000];
            longData.AsSpan().Fill((byte)'A');
            var shortData = new byte[100];
            shortData.AsSpan().Fill((byte)'B');

            var buffer = new SftpWriteRequestBuffer(handle, longData.Length, usePool);
            var array = (byte[])typeof(SftpWriteRequestBuffer).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(buffer)!;

            // The buffer is reused for every request of an upload: the last one may be shorter than an earlier one.
            longData.CopyTo(buffer.Data.AsSpan());
            buffer.DataLength = longData.Length;
            shortData.CopyTo(buffer.Data.AsSpan());
            buffer.DataLength = shortData.Length;

            Assert.IsTrue(array.AsSpan().IndexOf((byte)'A') >= 0);

            buffer.Dispose();

            Assert.IsTrue(array.AsSpan().IndexOfAny((byte)'A', (byte)'B') < 0, "The file data is still in the array after Dispose.");
        }

#if NET
        // The buffer holds the file data of each write request until it is sent: if the garbage collector moved the
        // array, the old copy would stay in the memory it leaves behind, out of reach of any clearing.
        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void TheArray_IsPinned(bool usePool)
        {
            var witness = Renci.SshNet.Tests.Common.PinnedArrayAssert.CreateWitness();

            using var buffer = new SftpWriteRequestBuffer(new byte[] { 1, 2, 3, 4 }, 40000, usePool);
            var array = (byte[])typeof(SftpWriteRequestBuffer).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(buffer)!;

            Renci.SshNet.Tests.Common.PinnedArrayAssert.IsPinned(array, witness, "The array is not pinned.");
        }
#endif

        [TestMethod]
        public void Dispose_Pooled_ReturnsTheArrayToThePool()
        {
            var buffer = new SftpWriteRequestBuffer(new byte[] { 1, 2, 3, 4 }, 3000, usePool: true);
            var array = (byte[])typeof(SftpWriteRequestBuffer).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(buffer)!;

            buffer.Dispose();

            // The pool hands out the array that was returned last.
            var rented = Renci.SshNet.Common.PinnedArrayPool.Rent(array.Length);

            Assert.AreSame(array, rented, "The array was not returned to the pool.");

            Renci.SshNet.Common.PinnedArrayPool.Return(rented);
        }

        [TestMethod]
        public void Dispose_NotPooled_KeepsTheArrayOutOfThePool()
        {
            var buffer = new SftpWriteRequestBuffer(new byte[] { 1, 2, 3, 4 }, 4096 - 29, usePool: false);
            var array = (byte[])typeof(SftpWriteRequestBuffer).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(buffer)!;

            Assert.AreEqual(4096, array.Length);

            buffer.Dispose();

            var rented = Renci.SshNet.Common.PinnedArrayPool.Rent(4096);

            Assert.AreNotSame(array, rented, "An array that was not rented was given to the pool.");

            Renci.SshNet.Common.PinnedArrayPool.Return(rented);
        }

        [TestMethod]
        public void Dispose_Twice_DoesNotThrow()
        {
            var buffer = new SftpWriteRequestBuffer(new byte[] { 1 }, 0, "s3cr3t"u8, usePool: true);

            buffer.Dispose();
            buffer.Dispose();
        }
    }
}
