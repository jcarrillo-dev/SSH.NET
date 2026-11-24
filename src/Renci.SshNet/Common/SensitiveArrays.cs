#nullable enable
using System;
using System.Collections.Generic;

namespace Renci.SshNet.Common
{
    /// <summary>
    /// The arrays that hold a credential in the clear while it is being used: a passphrase and what is derived from it,
    /// and a private key file with what it decodes and decrypts to while the key is read.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The arrays that it creates are pinned (<see cref="PinnedArrayPool.Allocate(int)"/>): an ordinary array may be moved
    /// by the garbage collector before it is cleared, and the copy left behind is out of reach. The arrays that other code
    /// created (a decryption, a hash) are added to be cleared as well, although they may have been moved before.
    /// </para>
    /// <para>
    /// Every array is cleared when the instance is disposed. An array that outlives the instance, such as the private part
    /// of a key, must be a copy that its owner clears.
    /// </para>
    /// </remarks>
    internal sealed class SensitiveArrays : IDisposable
    {
        [ThreadStatic]
        private static Action<string, byte[]>? t_clearingForTesting;

        [ThreadStatic]
        private static Action<string, char[]>? t_clearingCharsForTesting;

        private readonly List<(string Name, byte[] Array)> _arrays = [];
        private readonly List<(string Name, char[] Array)> _chars = [];

        /// <summary>
        /// Gets or sets what the tests are told, on the thread that clears it, of each array just before it is cleared:
        /// its name and the array with its content.
        /// </summary>
        internal static Action<string, byte[]>? ClearingForTesting
        {
            get { return t_clearingForTesting; }
            set { t_clearingForTesting = value; }
        }

        /// <summary>
        /// Gets or sets what the tests are told of each array of characters just before it is cleared.
        /// </summary>
        internal static Action<string, char[]>? ClearingCharsForTesting
        {
            get { return t_clearingCharsForTesting; }
            set { t_clearingCharsForTesting = value; }
        }

        /// <summary>
        /// Clears an array that holds a credential in the clear.
        /// </summary>
        /// <param name="name">What the array holds, for the tests.</param>
        /// <param name="array">The array, or <see langword="null"/>.</param>
        public static void Clear(string name, byte[]? array)
        {
            if (array is null || array.Length == 0)
            {
                return;
            }

            t_clearingForTesting?.Invoke(name, array);
            array.AsSpan().Clear();
        }

        /// <summary>
        /// Clears an array of characters that holds a credential in the clear.
        /// </summary>
        /// <param name="name">What the array holds, for the tests.</param>
        /// <param name="array">The array, or <see langword="null"/>.</param>
        public static void Clear(string name, char[]? array)
        {
            if (array is null || array.Length == 0)
            {
                return;
            }

            t_clearingCharsForTesting?.Invoke(name, array);
            array.AsSpan().Clear();
        }

        /// <summary>
        /// Creates a pinned array of exactly <paramref name="length"/> bytes that is cleared with this instance.
        /// </summary>
        /// <param name="name">What the array is going to hold, for the tests.</param>
        /// <param name="length">The length of the array.</param>
        /// <returns>A zeroed array.</returns>
        public byte[] Allocate(string name, int length)
        {
            var array = PinnedArrayPool.Allocate(length);
            _arrays.Add((name, array));
            return array;
        }

        /// <summary>
        /// Creates a pinned copy of <paramref name="source"/> that is cleared with this instance.
        /// </summary>
        /// <param name="name">What the array holds, for the tests.</param>
        /// <param name="source">The bytes to copy.</param>
        /// <returns>The copy.</returns>
        public byte[] Copy(string name, ReadOnlySpan<byte> source)
        {
            var array = Allocate(name, source.Length);
            source.CopyTo(array);
            return array;
        }

        /// <summary>
        /// Creates a pinned array of characters of exactly <paramref name="length"/> that is cleared with this instance.
        /// </summary>
        /// <param name="name">What the array is going to hold, for the tests.</param>
        /// <param name="length">The length of the array.</param>
        /// <returns>A zeroed array.</returns>
        public char[] AllocateChars(string name, int length)
        {
#if NET
            var array = GC.AllocateArray<char>(length, pinned: true);
#else
            var array = new char[length];
#endif
            _chars.Add((name, array));
            return array;
        }

        /// <summary>
        /// Adds an array that other code created, to be cleared with this instance.
        /// </summary>
        /// <param name="name">What the array holds, for the tests.</param>
        /// <param name="array">The array.</param>
        /// <returns><paramref name="array"/>.</returns>
        public byte[] Add(string name, byte[] array)
        {
            _arrays.Add((name, array));
            return array;
        }

        /// <summary>
        /// Clears every array.
        /// </summary>
        public void Dispose()
        {
            foreach (var (name, array) in _arrays)
            {
                Clear(name, array);
            }

            foreach (var (name, array) in _chars)
            {
                Clear(name, array);
            }

            _arrays.Clear();
            _chars.Clear();
        }
    }
}
