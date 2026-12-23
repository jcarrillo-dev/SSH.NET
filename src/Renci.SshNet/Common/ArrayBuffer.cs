#pragma warning disable
// Copied verbatim from https://github.com/dotnet/runtime/blob/591622c69134f9a790f902e364c7a6a5c572b12d/src/libraries/Common/src/System/Net/ArrayBuffer.cs
// except for DiscardAndClear, EnsureAvailableSpaceAndClear and ShrinkAndClear, which are not in dotnet/runtime, and for where
// the arrays come from: every buffer of this library that uses this struct holds channel or file data in the clear, so its arrays are
// ones that the garbage collector does not move (PinnedArrayPool): created to stay with the buffer, or rented and returned
// (cleared) when usePool is set, in place of ArrayPool<byte>.Shared.

// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

using Renci.SshNet.Common;

namespace System.Net
{
    // Warning: Mutable struct!
    // The purpose of this struct is to simplify buffer management.
    // It manages a sliding buffer where bytes can be added at the end and removed at the beginning.
    // [ActiveSpan/Memory] contains the current buffer contents; these bytes will be preserved
    // (copied, if necessary) on any call to EnsureAvailableBytes.
    // [AvailableSpan/Memory] contains the available bytes past the end of the current content,
    // and can be written to in order to add data to the end of the buffer.
    // Commit(byteCount) will extend the ActiveSpan by [byteCount] bytes into the AvailableSpan.
    // Discard(byteCount) will discard [byteCount] bytes as the beginning of the ActiveSpan.

    [StructLayout(LayoutKind.Auto)]
    internal struct ArrayBuffer : IDisposable
    {
        private readonly bool _usePool;
        private byte[] _bytes;
        private int _activeStart;
        private int _availableStart;

        // Invariants:
        // 0 <= _activeStart <= _availableStart <= bytes.Length

        public ArrayBuffer(int initialSize, bool usePool = false)
        {
            Debug.Assert(initialSize > 0 || usePool);

            _usePool = usePool;
            _bytes = initialSize == 0
                ? Array.Empty<byte>()
                : usePool ? PinnedArrayPool.Rent(initialSize) : PinnedArrayPool.Allocate(initialSize);
            _activeStart = 0;
            _availableStart = 0;
        }

        public ArrayBuffer(byte[] buffer)
        {
            Debug.Assert(buffer.Length > 0);

            _usePool = false;
            _bytes = buffer;
            _activeStart = 0;
            _availableStart = 0;
        }

        public void Dispose()
        {
            DiscardAll();

            byte[] array = _bytes;
            _bytes = null!;

            if (array is not null)
            {
                ReturnBufferIfPooled(array);
            }
        }

        // This is different from Dispose as the instance remains usable afterwards (_bytes will not be null).
        public void ClearAndReturnBuffer()
        {
            Debug.Assert(_usePool);
            Debug.Assert(_bytes is not null);

            DiscardAll();

            byte[] bufferToReturn = _bytes;
            _bytes = Array.Empty<byte>();
            ReturnBufferIfPooled(bufferToReturn);
        }

        public int ActiveLength => _availableStart - _activeStart;
        public Span<byte> ActiveSpan => new Span<byte>(_bytes, _activeStart, _availableStart - _activeStart);
        public ReadOnlySpan<byte> ActiveReadOnlySpan => new ReadOnlySpan<byte>(_bytes, _activeStart, _availableStart - _activeStart);
        public Memory<byte> ActiveMemory => new Memory<byte>(_bytes, _activeStart, _availableStart - _activeStart);

        public int AvailableLength => _bytes.Length - _availableStart;
        public Span<byte> AvailableSpan => _bytes.AsSpan(_availableStart);
        public Memory<byte> AvailableMemory => _bytes.AsMemory(_availableStart);
        public Memory<byte> AvailableMemorySliced(int length) => new Memory<byte>(_bytes, _availableStart, length);

        public int Capacity => _bytes.Length;
        public int ActiveStartOffset => _activeStart;

        public byte[] DangerousGetUnderlyingBuffer() => _bytes;

        public void Discard(int byteCount)
        {
            Debug.Assert(byteCount <= ActiveLength, $"Expected {byteCount} <= {ActiveLength}");
            _activeStart += byteCount;

            if (_activeStart == _availableStart)
            {
                _activeStart = 0;
                _availableStart = 0;
            }
        }

        // Not in dotnet/runtime. For buffers whose content must not outlive its consumption (what a terminal or a command
        // prints may be a secret): Discard leaves the discarded bytes in the array until later data overwrites them.
        public void DiscardAndClear(int byteCount)
        {
            Debug.Assert(byteCount <= ActiveLength, $"Expected {byteCount} <= {ActiveLength}");
            new Span<byte>(_bytes, _activeStart, byteCount).Clear();
            Discard(byteCount);
        }

        // Not in dotnet/runtime. Like EnsureAvailableSpace, but leaves no stale copy of the active bytes: it clears the
        // bytes vacated when they are shifted down and the old array when a larger one replaces it. A pooled buffer has
        // already returned the old array by then, and the pool cleared it: it must not be touched here, because another
        // owner may have rented it.
        public void EnsureAvailableSpaceAndClear(int byteCount)
        {
            if (byteCount <= AvailableLength)
            {
                return;
            }

            byte[] oldBytes = _bytes;
            int oldAvailableStart = _availableStart;

            EnsureAvailableSpaceCore(byteCount);

            if (ReferenceEquals(oldBytes, _bytes))
            {
                new Span<byte>(oldBytes, _availableStart, oldAvailableStart - _availableStart).Clear();
            }
            else if (!_usePool)
            {
                new Span<byte>(oldBytes, 0, oldAvailableStart).Clear();
            }
        }

        // Not in dotnet/runtime. Moves the active bytes, which must fit, to a new array of [capacity] bytes and clears the old
        // one: for a buffer that is not pooled and lives long, after an unusual amount of data made it grow.
        public void ShrinkAndClear(int capacity)
        {
            Debug.Assert(!_usePool && ActiveLength <= capacity && capacity < _bytes.Length);

            byte[] oldBytes = _bytes;
            int length = ActiveLength;

            _bytes = PinnedArrayPool.Allocate(capacity);
            Buffer.BlockCopy(oldBytes, _activeStart, _bytes, 0, length);
            new Span<byte>(oldBytes).Clear();

            _activeStart = 0;
            _availableStart = length;
        }

        public void DiscardAll()
        {
            _activeStart = 0;
            _availableStart = 0;
        }

        public void Commit(int byteCount)
        {
            Debug.Assert(byteCount <= AvailableLength);
            _availableStart += byteCount;
        }

        // Ensure at least [byteCount] bytes to write to.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void EnsureAvailableSpace(int byteCount)
        {
            if (byteCount > AvailableLength)
            {
                EnsureAvailableSpaceCore(byteCount);
            }
        }

        private void EnsureAvailableSpaceCore(int byteCount)
        {
            Debug.Assert(AvailableLength < byteCount);

            if (_bytes.Length == 0)
            {
                Debug.Assert(_usePool && _activeStart == 0 && _availableStart == 0);
                _bytes = PinnedArrayPool.Rent(byteCount);
                return;
            }

            int totalFree = _activeStart + AvailableLength;
            if (byteCount <= totalFree)
            {
                // We can free up enough space by just shifting the bytes down, so do so.
                Buffer.BlockCopy(_bytes, _activeStart, _bytes, 0, ActiveLength);
                _availableStart = ActiveLength;
                _activeStart = 0;
                Debug.Assert(byteCount <= AvailableLength);
                return;
            }

            int desiredSize = ActiveLength + byteCount;

            if ((uint)desiredSize > Array.MaxLength)
            {
                throw new OutOfMemoryException();
            }

            // Double the existing buffer size (capped at Array.MaxLength).
            int newSize = Math.Max(desiredSize, (int)Math.Min(Array.MaxLength, 2 * (uint)_bytes.Length));

            byte[] newBytes = _usePool ?
                PinnedArrayPool.Rent(newSize) :
                PinnedArrayPool.Allocate(newSize);
            byte[] oldBytes = _bytes;

            if (ActiveLength != 0)
            {
                Buffer.BlockCopy(oldBytes, _activeStart, newBytes, 0, ActiveLength);
            }

            _availableStart = ActiveLength;
            _activeStart = 0;

            _bytes = newBytes;
            ReturnBufferIfPooled(oldBytes);

            Debug.Assert(byteCount <= AvailableLength);
        }

        public void Grow()
        {
            EnsureAvailableSpaceCore(AvailableLength + 1);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void ReturnBufferIfPooled(byte[] buffer)
        {
            // The buffer may be Array.Empty<byte>()
            if (_usePool && buffer.Length > 0)
            {
                PinnedArrayPool.Return(buffer);
            }
        }
    }
}
