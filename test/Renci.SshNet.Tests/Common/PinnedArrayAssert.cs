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

        public static void IsPinned(Array array, byte[] witness, string message)
        {
            AssertCanBeToldApart(array, witness);

            Assert.AreEqual(PinnedGeneration, GC.GetGeneration(array), message);
        }

        /// <summary>
        /// Asserts that an array is an ordinary one, which the garbage collector may move: for the arrays that are known
        /// to be created by other code, so that the list of those stays exact.
        /// </summary>
        public static void IsNotPinned(Array array, byte[] witness, string message)
        {
            AssertCanBeToldApart(array, witness);

            Assert.AreNotEqual(PinnedGeneration, GC.GetGeneration(array), message);
        }

        /// <summary>
        /// Tells whether an array is pinned, once it can be told from an ordinary one (see <see cref="IsPinned"/>).
        /// </summary>
        public static bool IsPinnedArray(Array array, byte[] witness)
        {
            AssertCanBeToldApart(array, witness);

            return GC.GetGeneration(array) == PinnedGeneration;
        }

        /// <summary>
        /// Keeps the garbage collector from collecting until the returned object is disposed, if it can, so that the
        /// witness and the arrays created meanwhile stay young: some readers allocate enough (the memory of Argon2) to
        /// age the witness otherwise. If a collection happens anyway, the witness tells it.
        /// </summary>
        public static IDisposable NoCollections()
        {
            return new NoCollectionsScope();
        }

        private static void AssertCanBeToldApart(Array array, byte[] witness)
        {
            Assert.IsTrue(array.Length > 0 && Buffer.ByteLength(array) < LargeObjectSize, "An empty array or one of the large object heap cannot be told from a pinned one.");

            if (GC.GetGeneration(witness) >= PinnedGeneration)
            {
                Assert.Inconclusive("The witness created before the array has already reached the oldest generation: an ordinary array could not be told from a pinned one.");
            }
        }

        private sealed class NoCollectionsScope : IDisposable
        {
            private const long Bytes = 64 * 1024 * 1024;

            private readonly bool _isHeld;

            public NoCollectionsScope()
            {
                _isHeld = GC.TryStartNoGCRegion(Bytes);
            }

            public void Dispose()
            {
                if (_isHeld && System.Runtime.GCSettings.LatencyMode == System.Runtime.GCLatencyMode.NoGCRegion)
                {
                    GC.EndNoGCRegion();
                }
            }
        }
    }
}
#endif
