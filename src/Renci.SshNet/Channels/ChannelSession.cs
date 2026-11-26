using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;

using Renci.SshNet.Common;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Channels
{
    /// <summary>
    /// Implements Session SSH channel.
    /// </summary>
    internal sealed class ChannelSession : ClientChannel, IChannelSession
    {
        /// <summary>
        /// Synchronizes the state of a pending open of the channel between <see cref="Open(CancellationToken)"/>, the
        /// response of the server and <see cref="Dispose(bool)"/>.
        /// </summary>
        private readonly Lock _openLock = new Lock();

        /// <summary>
        /// Counts failed channel open attempts.
        /// </summary>
        private int _failedOpenAttempts;

        /// <summary>
        /// Holds a value indicating whether the session semaphore has been obtained by the current
        /// channel.
        /// </summary>
        /// <value>
        /// <c>0</c> when the session semaphore has not been obtained or has already been released,
        /// and <c>1</c> when the session has been obtained and still needs to be released.
        /// </value>
        private int _sessionSemaphoreObtained;

        /// <summary>
        /// Wait handle to signal when response was received to open the channel.
        /// </summary>
        private EventWaitHandle _channelOpenResponseWaitHandle = new AutoResetEvent(initialState: false);

        private EventWaitHandle _channelRequestResponse = new ManualResetEvent(initialState: false);

        private bool _channelRequestSuccess;

        /// <summary>
        /// Holds a value indicating whether a SSH_MSG_CHANNEL_OPEN message was sent and the server has not responded yet.
        /// </summary>
        private bool _isOpenResponsePending;

        /// <summary>
        /// Holds a value indicating whether <see cref="Open(CancellationToken)"/> stopped waiting for the response of the
        /// server, for example because <see cref="ConnectionInfo.Timeout"/> expired.
        /// </summary>
        /// <value>
        /// <see langword="true"/> when a confirmation that arrives afterwards must close the channel, since nobody
        /// will use it; otherwise, <see langword="false"/>.
        /// </value>
        private bool _isOpenAbandoned;

        /// <summary>
        /// Holds a value indicating whether <see cref="Dispose(bool)"/> was postponed until the server responds to an
        /// abandoned open, so that the channel can be closed on the server if the open is confirmed, or until the
        /// server closes a channel whose close we stopped waiting for.
        /// </summary>
        private bool _isDisposeDeferred;

        /// <summary>
        /// Holds a value indicating whether the session was disconnected or failed, after which the server can no
        /// longer respond.
        /// </summary>
        private bool _isSessionEnded;

        /// <summary>
        /// Initializes a new instance of the <see cref="ChannelSession"/> class.
        /// </summary>
        /// <param name="session">The session.</param>
        /// <param name="localChannelNumber">The local channel number.</param>
        /// <param name="localWindowSize">Size of the window.</param>
        /// <param name="localPacketSize">Size of the packet.</param>
        public ChannelSession(ISession session, uint localChannelNumber, uint localWindowSize, uint localPacketSize)
            : base(session, localChannelNumber, localWindowSize, localPacketSize)
        {
        }

        /// <summary>
        /// Gets the type of the channel.
        /// </summary>
        /// <value>
        /// The type of the channel.
        /// </value>
        public override ChannelTypes ChannelType
        {
            get { return ChannelTypes.Session; }
        }

        /// <summary>
        /// Opens the channel.
        /// </summary>
        /// <exception cref="SshOperationTimeoutException">No session channel became available, or the server did not respond, within <see cref="ConnectionInfo.Timeout"/>.</exception>
        public void Open()
        {
            Open(CancellationToken.None);
        }

        /// <summary>
        /// Opens the channel.
        /// </summary>
        /// <param name="cancellationToken">The token to stop waiting for a session channel to become available.</param>
        /// <exception cref="SshOperationTimeoutException">No session channel became available, or the server did not respond, within <see cref="ConnectionInfo.Timeout"/>.</exception>
        /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled while waiting for a session channel to become available.</exception>
        public void Open(CancellationToken cancellationToken)
        {
            // Try to open channel several times
            while (!IsOpen && _failedOpenAttempts < ConnectionInfo.RetryAttempts)
            {
                SendChannelOpenMessage(cancellationToken);
                try
                {
                    WaitOnHandle(_channelOpenResponseWaitHandle);
                }
                catch (Exception)
                {
                    // The server may still confirm the channel open after we stop waiting: the channel would then be
                    // open on the server without anybody using or closing it, so a late confirmation closes it.
                    lock (_openLock)
                    {
                        _isOpenAbandoned = _isOpenResponsePending;
                    }

                    // avoid leaking session semaphore
                    ReleaseSemaphore();
                    throw;
                }
            }

            if (!IsOpen)
            {
                throw new SshChannelOpenRejectedException(string.Format(CultureInfo.CurrentCulture, "Failed to open a channel after {0} attempts.", _failedOpenAttempts));
            }
        }

        /// <summary>
        /// Called when channel is opened by the server.
        /// </summary>
        /// <param name="remoteChannelNumber">The remote channel number.</param>
        /// <param name="initialWindowSize">Initial size of the window.</param>
        /// <param name="maximumPacketSize">Maximum size of the packet.</param>
        protected override void OnOpenConfirmation(uint remoteChannelNumber, uint initialWindowSize, uint maximumPacketSize)
        {
            bool isOpenAbandoned;

            lock (_openLock)
            {
                _isOpenResponsePending = false;
                isOpenAbandoned = _isOpenAbandoned;
            }

            base.OnOpenConfirmation(remoteChannelNumber, initialWindowSize, maximumPacketSize);

            if (isOpenAbandoned)
            {
                // Nobody waits for this confirmation anymore: close the channel on the server. This runs on the
                // message listener thread, which must not wait for the SSH_MSG_CHANNEL_CLOSE of the server.
                SendCloseMessage();
                if (!IsConnected)
                {
                    CompleteDeferredDispose();
                }

                return;
            }

            _ = _channelOpenResponseWaitHandle.Set();
        }

        /// <summary>
        /// Called when channel failed to open.
        /// </summary>
        /// <param name="reasonCode">The reason code.</param>
        /// <param name="description">The description.</param>
        /// <param name="language">The language.</param>
        protected override void OnOpenFailure(uint reasonCode, string description, string language)
        {
            bool isOpenAbandoned;

            lock (_openLock)
            {
                _isOpenResponsePending = false;
                isOpenAbandoned = _isOpenAbandoned;
            }

            _failedOpenAttempts++;
            ReleaseSemaphore();

            if (isOpenAbandoned)
            {
                CompleteDeferredDispose();
                return;
            }

            _ = _channelOpenResponseWaitHandle.Set();
        }

        protected override void Close()
        {
            base.Close();

            // The server counts the channel towards its sessions until it sends its SSH_MSG_CHANNEL_CLOSE: when the
            // wait for that message timed out, keep the session semaphore until the message arrives (and closes the
            // channel again) or the session ends.
            if (!IsWaitingForServerClose || !IsConnected)
            {
                ReleaseSemaphore();
            }
        }

        /// <summary>
        /// Called when channel is closed by the server.
        /// </summary>
        protected override void OnClose()
        {
            base.OnClose();

            CompleteDeferredDispose();
        }

        /// <summary>
        /// Called when the session is disconnected.
        /// </summary>
        protected override void OnDisconnected()
        {
            base.OnDisconnected();

            OnSessionEnded();
        }

        /// <summary>
        /// Called when an error occurs in the session.
        /// </summary>
        /// <param name="exp">The exception.</param>
        protected override void OnErrorOccurred(Exception exp)
        {
            base.OnErrorOccurred(exp);

            OnSessionEnded();
        }

        /// <summary>
        /// Sends the pseudo terminal request.
        /// </summary>
        /// <param name="environmentVariable">The environment variable.</param>
        /// <param name="columns">The columns.</param>
        /// <param name="rows">The rows.</param>
        /// <param name="width">The width.</param>
        /// <param name="height">The height.</param>
        /// <param name="terminalModeValues">The terminal mode values.</param>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendPseudoTerminalRequest(string environmentVariable, uint columns, uint rows, uint width, uint height, IDictionary<TerminalModes, uint> terminalModeValues)
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new PseudoTerminalRequestInfo(environmentVariable, columns, rows, width, height, terminalModeValues)));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        /// <summary>
        /// Sends the X11 forwarding request.
        /// </summary>
        /// <param name="isSingleConnection">if set to <see langword="true"/> the it is single connection.</param>
        /// <param name="protocol">The protocol.</param>
        /// <param name="cookie">The cookie.</param>
        /// <param name="screenNumber">The screen number.</param>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendX11ForwardingRequest(bool isSingleConnection, string protocol, byte[] cookie, uint screenNumber)
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new X11ForwardingRequestInfo(isSingleConnection, protocol, cookie, screenNumber)));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        /// <summary>
        /// Sends the environment variable request.
        /// </summary>
        /// <param name="variableName">Name of the variable.</param>
        /// <param name="variableValue">The variable value.</param>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendEnvironmentVariableRequest(string variableName, string variableValue)
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new EnvironmentVariableRequestInfo(variableName, variableValue)));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        /// <summary>
        /// Sends the shell request.
        /// </summary>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendShellRequest()
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new ShellRequestInfo()));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        /// <summary>
        /// Sends the exec request.
        /// </summary>
        /// <param name="command">The command.</param>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendExecRequest(string command)
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new ExecRequestInfo(command, ConnectionInfo.Encoding)));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        /// <summary>
        /// Sends the exec request.
        /// </summary>
        /// <param name="breakLength">Length of the break.</param>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendBreakRequest(uint breakLength)
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new BreakRequestInfo(breakLength)));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        /// <summary>
        /// Sends the subsystem request.
        /// </summary>
        /// <param name="subsystem">The subsystem.</param>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendSubsystemRequest(string subsystem)
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new SubsystemRequestInfo(subsystem)));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        /// <summary>
        /// Sends the window change request.
        /// </summary>
        /// <param name="columns">The columns.</param>
        /// <param name="rows">The rows.</param>
        /// <param name="width">The width.</param>
        /// <param name="height">The height.</param>
        public void SendWindowChangeRequest(uint columns, uint rows, uint width, uint height)
        {
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new WindowChangeRequestInfo(columns, rows, width, height)));
        }

        /// <summary>
        /// Sends the local flow request.
        /// </summary>
        /// <param name="clientCanDo">if set to <see langword="true"/> [client can do].</param>
        public void SendLocalFlowRequest(bool clientCanDo)
        {
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new XonXoffRequestInfo(clientCanDo)));
        }

        /// <summary>
        /// Sends the signal request.
        /// </summary>
        /// <param name="signalName">Name of the signal.</param>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendSignalRequest(string signalName)
        {
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new SignalRequestInfo(signalName)));
            return true;
        }

        /// <summary>
        /// Sends eow@openssh.com request.
        /// </summary>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendEndOfWriteRequest()
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new EndOfWriteRequestInfo()));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        /// <summary>
        /// Sends keepalive@openssh.com request.
        /// </summary>
        /// <returns>
        /// <see langword="true"/> if request was successful; otherwise <see langword="false"/>.
        /// </returns>
        public bool SendKeepAliveRequest()
        {
            var requestResponse = ResetRequestResponse();
            SendMessage(new ChannelRequestMessage(RemoteChannelNumber, new KeepAliveRequestInfo()));
            WaitOnHandle(requestResponse);
            return _channelRequestSuccess;
        }

        // The handle of the response to a request, reset for this one. Dispose sets it to null, and another thread may dispose
        // the channel meanwhile: the request fails then as on a disposed channel, instead of with a NullReferenceException.
        private EventWaitHandle ResetRequestResponse()
        {
            var requestResponse = _channelRequestResponse;

            ObjectDisposedException.ThrowIf(requestResponse is null, this);

            _ = requestResponse.Reset();
            return requestResponse;
        }

        /// <summary>
        /// Called when channel request was successful.
        /// </summary>
        protected override void OnSuccess()
        {
            base.OnSuccess();

            _channelRequestSuccess = true;
            _ = _channelRequestResponse?.Set();
        }

        /// <summary>
        /// Called when channel request failed.
        /// </summary>
        protected override void OnFailure()
        {
            base.OnFailure();

            _channelRequestSuccess = false;
            _ = _channelRequestResponse?.Set();
        }

        /// <summary>
        /// Sends the channel open message.
        /// </summary>
        /// <exception cref="SshConnectionException">The client is not connected.</exception>
        /// <exception cref="SshOperationTimeoutException">The operation timed out.</exception>
        /// <exception cref="InvalidOperationException">The size of the packet exceeds the maximum size defined by the protocol.</exception>
        /// <remarks>
        /// <para>
        /// When a session semaphore for this instance has not yet been obtained by this or any other thread,
        /// the thread will block until such a semaphore is available and send a <see cref="ChannelOpenMessage"/>
        /// to the remote host. It waits up to <see cref="ConnectionInfo.Timeout"/>, and until
        /// <paramref name="cancellationToken"/> is canceled.
        /// </para>
        /// <para>
        /// Note that the session semaphore is released in any of the following cases:
        /// <list type="bullet">
        ///   <item>
        ///     <description>A <see cref="ChannelOpenFailureMessage"/> is received for the channel being opened.</description>
        ///   </item>
        ///   <item>
        ///     <description>The remote host does not respond to the <see cref="ChannelOpenMessage"/> within the configured <see cref="ConnectionInfo.Timeout"/>.</description>
        ///   </item>
        ///   <item>
        ///     <description>The remote host closes the channel.</description>
        ///   </item>
        ///   <item>
        ///     <description>
        ///     The <see cref="ChannelSession"/> is disposed; when the remote host does not close the channel within
        ///     the configured <see cref="ConnectionInfo.ChannelCloseTimeout"/>, the semaphore is released when it does,
        ///     or when the session ends.
        ///     </description>
        ///   </item>
        ///   <item>
        ///     <description>A socket error occurs sending a message to the remote host.</description>
        ///   </item>
        /// </list>
        /// </para>
        /// <para>
        /// If the session semaphore was already obtained for this instance (and not released), then this method
        /// immediately returns control to the caller. This should only happen when another thread has obtain the
        /// session semaphore and already sent the <see cref="ChannelOpenMessage"/>, but the remote host did not
        /// confirmed or rejected attempt to open the channel.
        /// </para>
        /// </remarks>
        private void SendChannelOpenMessage(CancellationToken cancellationToken)
        {
            // do not allow the ChannelOpenMessage to be sent again until we've
            // had a response on the previous attempt for the current channel
            if (Interlocked.CompareExchange(ref _sessionSemaphoreObtained, 1, 0) == 0)
            {
                WaitForSessionSemaphore(cancellationToken);

                lock (_openLock)
                {
                    _isOpenResponsePending = true;
                }

                SendMessage(new ChannelOpenMessage(LocalChannelNumber,
                                                   LocalWindowSize,
                                                   LocalPacketSize,
                                                   new SessionChannelOpenInfo()));
            }
        }

        /// <summary>
        /// Waits for a session channel to become available, up to <see cref="ConnectionInfo.Timeout"/>.
        /// </summary>
        /// <param name="cancellationToken">The token to stop waiting.</param>
        /// <exception cref="SshOperationTimeoutException">No session channel became available within <see cref="ConnectionInfo.Timeout"/>.</exception>
        /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
        /// <remarks>
        /// A session channel stays unavailable while <see cref="ConnectionInfo.MaxSessions"/> channels are open, or
        /// are still open on the server because it has not closed them yet.
        /// </remarks>
        private void WaitForSessionSemaphore(CancellationToken cancellationToken)
        {
            TimeSpan timeout;
            bool isSemaphoreObtained;

            try
            {
                if (SessionSemaphore.Wait(0, cancellationToken))
                {
                    return;
                }

                timeout = ConnectionInfo.Timeout;
                isSemaphoreObtained = SessionSemaphore.Wait(timeout, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                _ = Interlocked.Exchange(ref _sessionSemaphoreObtained, 0);
                throw;
            }

            if (!isSemaphoreObtained)
            {
                _ = Interlocked.Exchange(ref _sessionSemaphoreObtained, 0);
                throw new SshOperationTimeoutException(string.Format(CultureInfo.CurrentCulture,
                                                                     "Timed out waiting for a session channel to become available (Timeout: {0}): the maximum number of session channels are open, or are still being closed by the server.",
                                                                     timeout));
            }
        }

        /// <summary>
        /// Releases unmanaged and - optionally - managed resources.
        /// </summary>
        /// <param name="disposing"><see langword="true"/> to release both managed and unmanaged resources; <see langword="false"/> to release only unmanaged resources.</param>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                lock (_openLock)
                {
                    // The server has not responded yet to an open that we stopped waiting for: keep listening for its
                    // response, to close the channel on the server if it confirms the open. The channel is disposed
                    // when the server closes it, rejects the open or the session ends.
                    if (_isOpenAbandoned && _isOpenResponsePending && !_isSessionEnded && IsConnected)
                    {
                        _isDisposeDeferred = true;
                        return;
                    }
                }

                // Close the channel before disposing it, to know whether the server closed it in time.
                Close();

                lock (_openLock)
                {
                    // The wait for the SSH_MSG_CHANNEL_CLOSE of the server timed out: keep listening for it, to
                    // release the session semaphore when the server actually closes the channel. The channel is
                    // disposed when that message arrives or the session ends.
                    if (IsWaitingForServerClose && !_isSessionEnded && IsConnected)
                    {
                        _isDisposeDeferred = true;
                        return;
                    }
                }
            }

            base.Dispose(disposing);

            if (disposing)
            {
                var channelOpenResponseWaitHandle = _channelOpenResponseWaitHandle;
                if (channelOpenResponseWaitHandle != null)
                {
                    _channelOpenResponseWaitHandle = null;
                    channelOpenResponseWaitHandle.Dispose();
                }

                var channelRequestResponse = _channelRequestResponse;
                if (channelRequestResponse != null)
                {
                    _channelRequestResponse = null;
                    channelRequestResponse.Dispose();
                }
            }
        }

        /// <summary>
        /// Completes a <see cref="Dispose(bool)"/> that was postponed until the server responds to an abandoned open
        /// or closes the channel.
        /// </summary>
        private void CompleteDeferredDispose()
        {
            lock (_openLock)
            {
                if (!_isDisposeDeferred)
                {
                    return;
                }

                _isDisposeDeferred = false;
            }

            Dispose(disposing: true);
        }

        /// <summary>
        /// Stops waiting for the response to an abandoned open, or for the server to close the channel, when the
        /// session ends, as the server can no longer respond.
        /// </summary>
        private void OnSessionEnded()
        {
            lock (_openLock)
            {
                _isOpenResponsePending = false;
                _isSessionEnded = true;
            }

            if (IsWaitingForServerClose)
            {
                ReleaseSemaphore();
            }

            CompleteDeferredDispose();
        }

        /// <summary>
        /// Releases the session semaphore.
        /// </summary>
        /// <remarks>
        /// When the session semaphore has already been released, or was never obtained by
        /// this instance, then this method does nothing.
        /// </remarks>
        private void ReleaseSemaphore()
        {
            if (Interlocked.CompareExchange(ref _sessionSemaphoreObtained, 0, 1) == 1)
            {
                _ = SessionSemaphore.Release();
            }
        }
    }
}
