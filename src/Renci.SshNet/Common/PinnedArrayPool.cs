#nullable enable
using System;
using System.Collections.Concurrent;
using System.Threading;

namespace Renci.SshNet.Common
{
    /// <summary>
    /// Arrays that the garbage collector never moves, for the buffers that hold in the clear what goes through a
    /// channel (what a command or a terminal prints, what is typed, the content of a file).
    /// </summary>
    /// <remarks>
    /// <para>
    /// An ordinary array below the large object size is born in the youngest generation and, while it is young, a
    /// compacting collection moves it: the bytes it held stay in the memory it leaves behind, and clearing the array
    /// afterwards does not reach that copy. A pinned array has a single copy, the one that is cleared.
    /// </para>
    /// <para>
    /// Pinned arrays are only collected by full collections, so the buffers that are created often rent theirs here
    /// and return them: the arrays are reused, by sizes that are powers of two and up to a limit per size. An array
    /// is cleared when it is returned, whatever its owner cleared before.
    /// </para>
    /// <para>
    /// On the target frameworks without a pinned object heap (.NET Framework and .NET Standard 2.0) the arrays are
    /// ordinary ones: they are reused and cleared in the same way, but the garbage collector may move them.
    /// </para>
    /// </remarks>
    internal static class PinnedArrayPool
    {
        /// <summary>
        /// The length of the largest array that is kept for reuse. Larger arrays are created to measure and not kept.
        /// </summary>
        internal const int MaximumPooledLength = 1024 * 1024;

        /// <summary>
        /// The length of the smallest array that is handed out.
        /// </summary>
        internal const int MinimumLength = 1024;

        /// <summary>
        /// The bytes that are kept at most for each length.
        /// </summary>
        /// <remarks>
        /// Enough for the arrays that are in use at once in the busiest case, so that they are reused and not dropped
        /// and created again: a download over SFTP reads ahead up to 100 chunks of 32 KiB per stream. Measured with
        /// a download of 128 MiB over three streams: 298 arrays of 32 KiB in use at the peak (under 10 MiB); with a
        /// limit of 4 MiB, 1947 arrays were dropped and as many pinned ones created again, and the download was
        /// about 9 % slower.
        /// </remarks>
        internal const int MaximumRetainedBytesPerLength = 16 * 1024 * 1024;

        private static readonly ConcurrentStack<byte[]>[] Free = CreateStacks();
        private static readonly int[] Retained = new int[Free.Length];

        /// <summary>
        /// Creates an array of exactly <paramref name="length"/> bytes that the garbage collector does not move, for a
        /// buffer that lives as long as its owner and is never returned.
        /// </summary>
        /// <param name="length">The length of the array.</param>
        /// <returns>
        /// A zeroed array of <paramref name="length"/> bytes.
        /// </returns>
        public static byte[] Allocate(int length)
        {
#if NET
            return GC.AllocateArray<byte>(length, pinned: true);
#else
            return new byte[length];
#endif
        }

        /// <summary>
        /// Rents an array of at least <paramref name="minimumLength"/> bytes that the garbage collector does not move.
        /// </summary>
        /// <param name="minimumLength">The minimum length of the array.</param>
        /// <returns>
        /// A zeroed array of at least <paramref name="minimumLength"/> bytes, to be given back with <see cref="Return(byte[])"/>.
        /// </returns>
        public static byte[] Rent(int minimumLength)
        {
            if (minimumLength <= 0)
            {
                return Array.Empty<byte>();
            }

            if (minimumLength > MaximumPooledLength)
            {
                return Allocate(minimumLength);
            }

            var index = IndexOf(minimumLength);

            if (Free[index].TryPop(out var array))
            {
                _ = Interlocked.Decrement(ref Retained[index]);
                return array;
            }

            return Allocate(MinimumLength << index);
        }

        /// <summary>
        /// Clears an array obtained from <see cref="Rent(int)"/> and keeps it for reuse if there is room for its length.
        /// </summary>
        /// <param name="array">The array. It must not be used afterwards.</param>
        public static void Return(byte[] array)
        {
            if (array.Length == 0)
            {
                return;
            }

            array.AsSpan().Clear();

            if (array.Length < MinimumLength || array.Length > MaximumPooledLength || (array.Length & (array.Length - 1)) != 0)
            {
                return;
            }

            var index = IndexOf(array.Length);

            if ((long)Interlocked.Increment(ref Retained[index]) * array.Length > MaximumRetainedBytesPerLength)
            {
                _ = Interlocked.Decrement(ref Retained[index]);
                return;
            }

            Free[index].Push(array);
        }

        private static int IndexOf(int length)
        {
            var index = 0;

            for (var pooledLength = MinimumLength; pooledLength < length; pooledLength <<= 1)
            {
                index++;
            }

            return index;
        }

        private static ConcurrentStack<byte[]>[] CreateStacks()
        {
            var count = IndexOf(MaximumPooledLength) + 1;
            var stacks = new ConcurrentStack<byte[]>[count];

            for (var i = 0; i < count; i++)
            {
                stacks[i] = new ConcurrentStack<byte[]>();
            }

            return stacks;
        }
    }
}
