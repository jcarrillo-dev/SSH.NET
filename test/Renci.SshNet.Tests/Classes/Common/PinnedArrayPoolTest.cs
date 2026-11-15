using System;
#if NET
using System.Reflection;
#endif

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
#if NET
using Renci.SshNet.Tests.Common;
#endif

namespace Renci.SshNet.Tests.Classes.Common
{
    /// <summary>
    /// The pool of the arrays that hold channel or file data in the clear: the garbage collector does not move them,
    /// they are reused, and they are cleared when they are returned.
    /// </summary>
    [TestClass]
    public class PinnedArrayPoolTest
    {
        [TestMethod]
        [DataRow(1, 1024)]
        [DataRow(1024, 1024)]
        [DataRow(1025, 2048)]
        [DataRow(40000, 65536)]
        [DataRow(1024 * 1024, 1024 * 1024)]
        public void Rent_ReturnsAZeroedArrayOfTheNextPooledLength(int minimumLength, int expectedLength)
        {
            var array = PinnedArrayPool.Rent(minimumLength);

            Assert.AreEqual(expectedLength, array.Length);
            Assert.IsTrue(array.AsSpan().IndexOfAnyExcept((byte)0) < 0);

            PinnedArrayPool.Return(array);
        }

        [TestMethod]
        public void Rent_Zero_ReturnsTheEmptyArray()
        {
            Assert.AreEqual(0, PinnedArrayPool.Rent(0).Length);

            PinnedArrayPool.Return(Array.Empty<byte>());
        }

        [TestMethod]
        public void Return_ClearsTheArrayAndTheNextRentGetsIt()
        {
            var array = PinnedArrayPool.Rent(3000);
            array.AsSpan().Fill((byte)'A');

            PinnedArrayPool.Return(array);

            Assert.IsTrue(array.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The array was kept for reuse with the data in it.");

            var rented = PinnedArrayPool.Rent(3000);

            Assert.AreSame(array, rented, "The returned array was not reused.");

            PinnedArrayPool.Return(rented);
        }

        [TestMethod]
        public void Return_AboveTheMaximumPooledLength_ClearsTheArrayAndDoesNotKeepIt()
        {
            var array = PinnedArrayPool.Rent(PinnedArrayPool.MaximumPooledLength + 1);

            Assert.AreEqual(PinnedArrayPool.MaximumPooledLength + 1, array.Length);

            array.AsSpan().Fill((byte)'A');

            PinnedArrayPool.Return(array);

            Assert.IsTrue(array.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The array was dropped with the data in it.");
            Assert.AreNotSame(array, PinnedArrayPool.Rent(PinnedArrayPool.MaximumPooledLength + 1));
        }

        [TestMethod]
        public void Return_AnArrayThatIsNotOfAPooledLength_ClearsItAndDoesNotKeepIt()
        {
            var array = PinnedArrayPool.Allocate(3000);
            array.AsSpan().Fill((byte)'A');

            PinnedArrayPool.Return(array);

            Assert.IsTrue(array.AsSpan().IndexOfAnyExcept((byte)0) < 0, "The array was dropped with the data in it.");

            var rented = PinnedArrayPool.Rent(3000);

            Assert.AreNotSame(array, rented);

            PinnedArrayPool.Return(rented);
        }

        [TestMethod]
        public void Return_MoreThanTheLimitForALength_KeepsOnlyUpToTheLimit()
        {
            const int length = PinnedArrayPool.MaximumPooledLength;
            const int limit = PinnedArrayPool.MaximumRetainedBytesPerLength / length;

            var arrays = new byte[limit + 1][];

            for (var i = 0; i < arrays.Length; i++)
            {
                arrays[i] = PinnedArrayPool.Rent(length);
            }

            foreach (var array in arrays)
            {
                PinnedArrayPool.Return(array);
            }

            // The arrays come back in the reverse order of their return; the one returned over the limit was dropped.
            for (var i = limit - 1; i >= 0; i--)
            {
                Assert.AreSame(arrays[i], PinnedArrayPool.Rent(length), "An array within the limit was not kept.");
            }

            var next = PinnedArrayPool.Rent(length);

            Assert.IsTrue(Array.IndexOf(arrays, next) < 0, "An array over the limit was kept.");
        }

#if NET
        [TestMethod]
        public void Allocate_TheArrayIsPinned()
        {
            var witness = PinnedArrayAssert.CreateWitness();

            var array = PinnedArrayPool.Allocate(3000);

            Assert.AreEqual(3000, array.Length);
            PinnedArrayAssert.IsPinned(array, witness, "The array is not pinned.");
        }

        [TestMethod]
        public void Rent_TheNewArraysArePinned()
        {
            const int length = 64 * 1024;

            // The arrays that the pool keeps of this length are rented first: the next one is created now, after the
            // witness, and not one that the pool kept from before.
            var kept = new byte[RetainedCount(length)][];

            for (var i = 0; i < kept.Length; i++)
            {
                kept[i] = PinnedArrayPool.Rent(length);
            }

            var witness = PinnedArrayAssert.CreateWitness();
            var array = PinnedArrayPool.Rent(length);

            try
            {
                Assert.AreEqual(0, RetainedCount(length), "The pool was expected to have no array of this length left.");
                PinnedArrayAssert.IsPinned(array, witness, "The array is not pinned.");
            }
            finally
            {
                PinnedArrayPool.Return(array);

                foreach (var keptArray in kept)
                {
                    PinnedArrayPool.Return(keptArray);
                }
            }
        }

        private static int RetainedCount(int length)
        {
            var retained = (int[])typeof(PinnedArrayPool).GetField("Retained", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;

            return retained[System.Numerics.BitOperations.Log2((uint)(length / PinnedArrayPool.MinimumLength))];
        }
#endif
    }
}
