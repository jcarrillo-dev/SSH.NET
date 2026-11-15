#if NET
using System;

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Renci.SshNet.Tests.Common
{
    /// <summary>
    /// Tells an array that the garbage collector never moves (allocated in the pinned object heap) from an ordinary one.
    /// </summary>
    /// <remarks>
    /// An array of the pinned object heap reports the oldest generation from the moment it is created; an ordinary
    /// array below the large object size starts in generation 0 and only reports the oldest one after surviving two
    /// collections. The witness, an ordinary array created before the array under test, shows that this has not
    /// happened yet: while the witness is young, an ordinary array created after it is young too.
    /// </remarks>
    internal static class PinnedArrayAssert
    {
        private const int LargeObjectSize = 85000;

        private static readonly int PinnedGeneration = GC.GetGeneration(GC.AllocateArray<byte>(2048, pinned: true));

        /// <summary>
        /// Creates the witness. It must be created before the array that is going to be checked.
        /// </summary>
        public static byte[] CreateWitness()
        {
            return new byte[2048];
        }

        public static void IsPinned(byte[] array, byte[] witness, string message)
        {
            Assert.IsTrue(array.Length is > 0 and < LargeObjectSize, "An empty array or one of the large object heap cannot be told from a pinned one.");

            if (GC.GetGeneration(witness) >= PinnedGeneration)
            {
                Assert.Inconclusive("The witness created before the array has already reached the oldest generation: an ordinary array could not be told from a pinned one.");
            }

            Assert.AreEqual(PinnedGeneration, GC.GetGeneration(array), message);
        }
    }
}
#endif
