using System;
using System.Reflection;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes.Common
{
    [TestClass]
    public class ReadOnlyMemoryOwnerTest
    {
        [TestMethod]
        public void Slice_ClearsTheConsumedBytes()
        {
            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-content-of-a-remote-file");
            var owner = CreateOwner(secret);
            var rentedArray = UnderlyingArray(owner);

            owner.Slice(10);

            Assert.IsTrue(rentedArray.AsSpan(0, 10).IndexOfAnyExcept((byte)0) < 0, "The consumed bytes are still in the rented array.");
            CollectionAssert.AreEqual(secret.AsSpan(10).ToArray(), owner.Span.ToArray());

            // Consuming the rest returns the array to the pool.
            owner.Slice(secret.Length - 10);

            Assert.IsTrue(owner.IsEmpty);
            Assert.IsTrue(rentedArray.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The array went back to the pool with the consumed bytes in it.");
        }

        [TestMethod]
        public void Dispose_ClearsTheBytesThatWereNotConsumed()
        {
            var secret = System.Text.Encoding.ASCII.GetBytes("s3cr3t-content-of-a-remote-file");
            var owner = CreateOwner(secret);
            var rentedArray = UnderlyingArray(owner);

            owner.Slice(10);
            owner.Dispose();

            Assert.IsTrue(rentedArray.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The array went back to the pool with the unconsumed bytes in it.");
        }

        private static ReadOnlyMemoryOwner CreateOwner(byte[] content)
        {
            var buffer = new System.Net.ArrayBuffer(content.Length, usePool: true);
            content.CopyTo(buffer.AvailableSpan);
            buffer.Commit(content.Length);
            return new ReadOnlyMemoryOwner(buffer);
        }

        private static byte[] UnderlyingArray(ReadOnlyMemoryOwner owner)
        {
            var buffer = (System.Net.ArrayBuffer)typeof(ReadOnlyMemoryOwner).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(owner)!;
            return buffer.DangerousGetUnderlyingBuffer();
        }
    }
}
