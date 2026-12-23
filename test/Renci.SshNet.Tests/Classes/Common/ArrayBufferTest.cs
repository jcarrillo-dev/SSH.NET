using System;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes.Common
{
    /// <summary>
    /// Where the arrays of the buffers come from: a pooled buffer rents them from the pool of arrays that the garbage
    /// collector does not move and returns them; one that is not pooled keeps its own.
    /// </summary>
    [TestClass]
    public class ArrayBufferTest
    {
        [TestMethod]
        public void Pooled_EmptyBufferThatNeedsSpace_RentsFromThePoolAndDisposeReturnsTheArray()
        {
            // The pool hands out the array that was returned last.
            var parked = PinnedArrayPool.Rent(3000);
            PinnedArrayPool.Return(parked);

            var buffer = new System.Net.ArrayBuffer(0, usePool: true);

            buffer.EnsureAvailableSpace(3000);

            Assert.AreSame(parked, buffer.DangerousGetUnderlyingBuffer(), "The array was not rented from the pool.");

            buffer.AvailableSpan.Fill((byte)'A');
            buffer.Commit(3000);
            buffer.Dispose();

            Assert.IsTrue(parked.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The array went back to the pool with the data in it.");

            var rented = PinnedArrayPool.Rent(3000);

            Assert.AreSame(parked, rented, "The array was not returned to the pool.");

            PinnedArrayPool.Return(rented);
        }

        [TestMethod]
        public void NotPooled_Dispose_KeepsTheArrayOutOfThePool()
        {
            var buffer = new System.Net.ArrayBuffer(4096);
            var array = buffer.DangerousGetUnderlyingBuffer();

            Assert.AreEqual(4096, array.Length);

            buffer.Dispose();

            var rented = PinnedArrayPool.Rent(4096);

            Assert.AreNotSame(array, rented, "An array that another owner may still be writing to was given to the pool.");

            PinnedArrayPool.Return(rented);
        }

        [TestMethod]
        [DataRow(0)]
        [DataRow(700)]
        [DataRow(1024)]
        public void ShrinkAndClear_MovesTheActiveBytesAndClearsTheOldArray(int activeLength)
        {
            var active = new byte[activeLength];
            active.AsSpan().Fill((byte)'A');

            var buffer = new System.Net.ArrayBuffer(8192);
            var old = buffer.DangerousGetUnderlyingBuffer();
            old.AsSpan().Fill((byte)'z');
            active.CopyTo(old, 5000);
            buffer.Commit(5000 + activeLength);
            buffer.Discard(5000);

            buffer.ShrinkAndClear(1024);

            Assert.AreEqual(1024, buffer.Capacity);
            CollectionAssert.AreEqual(active, buffer.ActiveSpan.ToArray());
            Assert.AreEqual(1024 - activeLength, buffer.AvailableLength);
            Assert.AreEqual(-1, old.AsSpan().IndexOfAnyExcept((byte)0), "The array that was replaced still holds data.");
        }
    }
}
