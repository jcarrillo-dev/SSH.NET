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

#if NET
        // The bytes read from a file wait in this array until they are consumed: if the garbage collector moved it, the
        // old copy would stay in the memory it leaves behind, out of reach of any clearing.
        // The arrays that the pool keeps of that length are rented first: the array of the owner is created now, after the
        // witness. An array that the pool kept from an earlier test may be old enough to report the generation of a pinned
        // one, so the test would pass whatever the pool creates.
        [TestMethod]
        public void TheArray_IsPinned()
        {
            const int length = 40000;
            var kept = new byte[RetainedCount(length)][];

            for (var i = 0; i < kept.Length; i++)
            {
                kept[i] = PinnedArrayPool.Rent(length);
            }

            try
            {
                Assert.AreEqual(0, RetainedCount(length), "The pool was expected to have no array of this length left.");

                var witness = Renci.SshNet.Tests.Common.PinnedArrayAssert.CreateWitness();
                var owner = CreateOwner(new byte[length]);

                Renci.SshNet.Tests.Common.PinnedArrayAssert.IsPinned(UnderlyingArray(owner), witness, "The array is not pinned.");

                owner.Dispose();
            }
            finally
            {
                foreach (var keptArray in kept)
                {
                    PinnedArrayPool.Return(keptArray);
                }
            }
        }

        // The arrays that the pool keeps for reuse of the length it hands out for minimumLength.
        private static int RetainedCount(int minimumLength)
        {
            var retained = (int[])typeof(PinnedArrayPool).GetField("Retained", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
            var length = PinnedArrayPool.MinimumLength;
            var index = 0;

            while (length < minimumLength)
            {
                length <<= 1;
                index++;
            }

            return retained[index];
        }
#endif

        private static ReadOnlyMemoryOwner CreateOwner(byte[] content)
        {
            var buffer = new System.Net.ArrayBuffer(content.Length, usePool: true);
            content.CopyTo(buffer.AvailableSpan);
            buffer.Commit(content.Length);
            return new ReadOnlyMemoryOwner(buffer);
        }

        private static byte[] UnderlyingArray(ReadOnlyMemoryOwner owner)
        {
            var buffer = (System.Net.ArrayBuffer)typeof(ReadOnlyMemoryOwner).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(owner);
            return buffer.DangerousGetUnderlyingBuffer();
        }
    }
}
