#nullable enable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

using Renci.SshNet.Common;

namespace Renci.SshNet.Sftp
{
    public sealed partial class SftpFileStream
    {
        internal sealed class SftpFileReader : IDisposable
        {
            private readonly byte[] _handle;
            private readonly ISftpSession _sftpSession;
            private readonly int _maxPendingReads;
            private readonly ulong? _fileSize;
            private readonly ulong _end;
            private readonly Dictionary<ulong, Request> _requests = [];
            private readonly CancellationTokenSource _cts;

            private uint _chunkSize;

            private ulong _offset;
            private ulong _readAheadOffset;
            private int _currentMaxRequests;
            private ExceptionDispatchInfo? _exception;

            /// <summary>
            /// Initializes a new instance of the <see cref="SftpFileReader"/> class with the specified handle,
            /// <see cref="ISftpSession"/> and the maximum number of pending reads.
            /// </summary>
            /// <param name="handle">The file handle.</param>
            /// <param name="sftpSession">The SFTP session.</param>
            /// <param name="chunkSize">The size of a individual read-ahead chunk.</param>
            /// <param name="position">The starting offset in the file.</param>
            /// <param name="maxPendingReads">The maximum number of pending reads.</param>
            /// <param name="fileSize">The size of the file, if known; otherwise, <see langword="null"/>.</param>
            /// <param name="initialMaxRequests">The initial number of pending reads.</param>
            /// <param name="end">
            /// The offset where reading stops, if the caller reads up to a known point; otherwise, <see langword="null"/>.
            /// Unlike <paramref name="fileSize"/>, which only reduces the requests near the expected end of the file (the
            /// file may grow while it is read), no request goes past <paramref name="end"/> and the reader reports the end
            /// of the file when it gets there.
            /// </param>
            public SftpFileReader(byte[] handle, ISftpSession sftpSession, int chunkSize, long position, int maxPendingReads, ulong? fileSize = null, int initialMaxRequests = 1, ulong? end = null)
            {
                Debug.Assert(chunkSize > 0);
                Debug.Assert(position >= 0);
                Debug.Assert(initialMaxRequests >= 1);
                Debug.Assert(end is null || end >= (ulong)position);

                _handle = handle;
                _sftpSession = sftpSession;
                _chunkSize = (uint)chunkSize;
                _offset = _readAheadOffset = (ulong)position;
                _maxPendingReads = maxPendingReads;
                _fileSize = fileSize;
                _end = end ?? ulong.MaxValue;
                _currentMaxRequests = initialMaxRequests;

                _cts = new CancellationTokenSource();
            }

            public async Task<ReadOnlyMemoryOwner> ReadAsync(CancellationToken cancellationToken)
            {
                _exception?.Throw();

                try
                {
                    if (_offset >= _end)
                    {
                        // Everything up to the end has been read: there is no request for it, since none goes past
                        // the end.
                        _currentMaxRequests = 0;
                        return new ReadOnlyMemoryOwner(new System.Net.ArrayBuffer(0, usePool: true));
                    }

                    // Fill up the requests buffer with as many requests as we currently allow.
                    // On the first call to Read, that number is 1. On the second it is 2 etc.
                    // With a known end, the last request is cut at the end and none goes past it.
                    while (_requests.Count < _currentMaxRequests && _readAheadOffset < _end)
                    {
                        var count = (uint)Math.Min(_chunkSize, _end - _readAheadOffset);

                        AddRequest(_readAheadOffset, count);

                        _readAheadOffset += count;
                    }

                    var request = _requests[_offset];

                    var data = await request.Task.WaitAsync(cancellationToken).ConfigureAwait(false);

                    if (data.Length == 0)
                    {
                        // EOF. We effectively disable this instance - further reads will
                        // continue to return EOF.
                        _currentMaxRequests = 0;
                        return data;
                    }

                    if (data.Length > request.Count)
                    {
                        // The protocol does not allow it, and the offset of the next request would no longer be where
                        // this one ends: nothing that was not asked for is handed on. The data stays with its request
                        // and is cleared when the reader is disposed.
                        throw new SshException("The server returned more data than was requested.");
                    }

                    // Until the read is complete the data stays with its request: if the wait below is cancelled, the read
                    // can be done again and gets it again; if that wait or the request for the rest fails, Dispose clears
                    // it with the requests in flight. Removed before, it was lost in both cases (and the next read did not
                    // find its request).
                    var end = _offset + (ulong)data.Length;

                    if (data.Length < request.Count)
                    {
                        // We didn't receive all the data we requested.

                        // If we've read exactly up to our known file size and the next
                        // request is already in-flight, then wait for it and if it signals
                        // EOF (as is likely), then call EOF here and omit a final round-trip.
                        // This optimisation is mostly only beneficial to smaller files on
                        // higher latency connections.

                        var nextRequestOffset = _offset + request.Count;

                        if (end == _fileSize &&
                            _requests.TryGetValue(nextRequestOffset, out var nextRequest))
                        {
                            var nextRequestData = await nextRequest.Task.WaitAsync(cancellationToken).ConfigureAwait(false);

                            if (nextRequestData.Length == 0)
                            {
                                _ = _requests.Remove(_offset);
                                _offset = nextRequestOffset;
                                _currentMaxRequests = 0;
                                return data;
                            }
                        }

                        // Otherwise, add another request to fill in the gap.
                        AddRequest(end, request.Count - (uint)data.Length);

                        if (data.Length < _chunkSize)
                        {
                            // Right-size the buffer to match the amount that the server
                            // is willing to return.
                            // Note that this also happens near EOF.
                            _chunkSize = Math.Max(512, (uint)data.Length);
                        }
                    }

                    _ = _requests.Remove(_offset);

                    _offset = end;

                    if (_currentMaxRequests > 0)
                    {
                        if (_readAheadOffset > _fileSize + _chunkSize)
                        {
                            // If the file size is known and we've got requests
                            // out beyond that (plus a buffer for EOD read), then
                            // restrict the number of outgoing requests.
                            // This does nothing for the performance of this download
                            // but may reduce traffic for other downloads.
                            _currentMaxRequests = 1;
                        }
                        else if (_currentMaxRequests < _maxPendingReads)
                        {
                            _currentMaxRequests++;
                        }
                    }

                    return data;
                }
                catch (Exception ex) when (!(ex is OperationCanceledException oce && oce.CancellationToken == cancellationToken))
                {
                    // If the wait was cancelled then we will allow subsequent reads as normal.
                    // For any other errors, we prevent further read requests, effectively disabling
                    // this instance.
                    _currentMaxRequests = 0;
                    _exception = ExceptionDispatchInfo.Capture(ex);
                    throw;
                }
            }

            private void AddRequest(ulong offset, uint count)
            {
                _requests.Add(
                    offset,
                    new Request(
                        offset,
                        count,
                        _sftpSession.RequestReadAsync(_handle, offset, count, _cts.Token)));
            }

            public void Dispose()
            {
                _exception ??= ExceptionDispatchInfo.Capture(new ObjectDisposedException(GetType().FullName));

                if (_requests.Count > 0)
                {
                    _cts.Cancel();

                    foreach (var request in _requests.Values)
                    {
                        // Return rented buffers to the pool, or observe exception on
                        // the task as an effort to prevent unhandled exceptions.

                        if (request.Task.IsCompletedSuccessfully)
                        {
                            request.Task.GetAwaiter().GetResult().Dispose();
                        }
                        else
                        {
                            // The request may still be answered: the cancellation and the response race. Its buffer is
                            // then cleared and returned to the pool like the others, instead of being abandoned with
                            // the file data in it. Otherwise, the exception is observed.
                            _ = request.Task.ContinueWith(
                                static task =>
                                {
                                    if (task.IsCompletedSuccessfully)
                                    {
                                        task.GetAwaiter().GetResult().Dispose();
                                    }
                                    else
                                    {
                                        _ = task.Exception;
                                    }
                                },
                                CancellationToken.None,
                                TaskContinuationOptions.ExecuteSynchronously,
                                TaskScheduler.Default);
                        }
                    }

                    _requests.Clear();
                }

                _cts.Dispose();
            }

            private sealed class Request
            {
                public Request(ulong offset, uint count, Task<ReadOnlyMemoryOwner> task)
                {
                    Offset = offset;
                    Count = count;
                    Task = task;
                }

                public ulong Offset { get; }
                public uint Count { get; }
                public Task<ReadOnlyMemoryOwner> Task { get; }
            }
        }
    }
}
