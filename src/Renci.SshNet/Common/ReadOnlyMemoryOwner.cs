#nullable enable
using System;
using System.Buffers;
using System.Diagnostics;
using System.Net;

namespace Renci.SshNet.Common
{
    /// <summary>
    /// A type representing ownership of a rented, read-only buffer.
    /// </summary>
    internal sealed class ReadOnlyMemoryOwner : IMemoryOwner<byte>
    {
        private ArrayBuffer _buffer;

        public ReadOnlyMemoryOwner(ArrayBuffer buffer)
        {
            _buffer = buffer;

            AssertValid();
        }

        [Conditional("DEBUG")]
        private void AssertValid()
        {
            Debug.Assert(
                _buffer.ActiveLength > 0 || _buffer.AvailableLength == 0,
                "If the buffer is empty, then it should have been returned to the pool.");
        }

        public int Length
        {
            get
            {
                AssertValid();
                return _buffer.ActiveLength;
            }
        }

        public bool IsEmpty
        {
            get
            {
                AssertValid();
                return _buffer.ActiveLength == 0;
            }
        }

        public ReadOnlySpan<byte> Span
        {
            get
            {
                AssertValid();
                return _buffer.ActiveReadOnlySpan;
            }
        }

        Memory<byte> IMemoryOwner<byte>.Memory
        {
            get
            {
                AssertValid();
                return _buffer.ActiveMemory;
            }
        }

        /// <summary>
        /// Writes the bytes to <paramref name="destination"/> straight from the array of this buffer.
        /// </summary>
        /// <remarks>
        /// A stream that does not override <c>Write(ReadOnlySpan&lt;byte&gt;)</c> copies the bytes into an array of
        /// <see cref="ArrayPool{T}.Shared"/> and returns it without clearing it: the bytes read from a file would stay
        /// there, in an array that the garbage collector moves.
        /// </remarks>
        /// <param name="destination">The stream to write to.</param>
        public void WriteTo(System.IO.Stream destination)
        {
            AssertValid();

            destination.Write(_buffer.DangerousGetUnderlyingBuffer(), _buffer.ActiveStartOffset, _buffer.ActiveLength);
        }

        public void Slice(int start)
        {
            AssertValid();

            // What was read from a remote file must not go back to the pool, where it would stay until the array is
            // rented and overwritten: the consumed bytes are cleared here and the rest in Dispose.
            _buffer.DiscardAndClear(start);

            if (_buffer.ActiveLength == 0)
            {
                // Return the rented buffer as soon as it's no longer in use.
                _buffer.ClearAndReturnBuffer();
            }
        }

        public void Dispose()
        {
            AssertValid();

            // ClearAndReturnBuffer only resets the offsets: the bytes that were not consumed are cleared first.
            _buffer.ActiveSpan.Clear();
            _buffer.ClearAndReturnBuffer();
        }
    }
}
