using System;
using System.Diagnostics;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Messages.Transport;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The server stops reading from the socket while another thread is sending: once the TCP send buffer
    /// is full, that send blocks in the socket with the session's write lock held. Disposing the session
    /// must not wait for that send to complete, and must unblock it by closing the socket.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_DisposeWhileSendIsBlocked : SessionTest_ConnectedBase
    {
        private readonly ManualResetEventSlim _serverReadsResumed = new ManualResetEventSlim(initialState: false);
        private volatile bool _serverReadsPaused;
        private Thread _senderThread;
        private Exception _senderException;
        private long _packetsSent;
        private TimeSpan _disposeDuration;
        private bool _disposeCompleted;
        private bool _senderCompleted;

        protected override void SetupData()
        {
            base.SetupData();

            ServerListener.BytesReceived += (received, socket) =>
                {
                    if (_serverReadsPaused)
                    {
                        // Stop reading from the socket until the test is done.
                        _ = _serverReadsResumed.Wait(TimeSpan.FromSeconds(30));
                    }
                };
        }

        protected override void Act()
        {
            _serverReadsPaused = true;

            _senderThread = new Thread(() =>
                {
                    var data = new byte[16 * 1024];

                    try
                    {
                        while (true)
                        {
                            Session.SendMessage(new IgnoreMessage(data));
                            _ = Interlocked.Increment(ref _packetsSent);
                        }
                    }
                    catch (Exception ex)
                    {
                        _senderException = ex;
                    }
                })
            {
                IsBackground = true
            };
            _senderThread.Start();

            WaitUntilSenderIsBlocked();

            var stopwatch = Stopwatch.StartNew();
            var dispose = new Thread(Session.Dispose) { IsBackground = true };
            dispose.Start();
            _disposeCompleted = dispose.Join(TimeSpan.FromSeconds(10));
            _disposeDuration = stopwatch.Elapsed;

            _senderCompleted = _senderThread.Join(TimeSpan.FromSeconds(10));
        }

        [TestCleanup]
        public void ResumeServerReads()
        {
            // Let a send that is still blocked (for example before the fix) complete, so that the base cleanup
            // can dispose the session.
            _serverReadsResumed.Set();
            _ = _senderThread?.Join(TimeSpan.FromSeconds(10));
        }

        [TestMethod]
        public void SenderShouldHaveFilledTheSocket()
        {
            Assert.IsGreaterThan(0L, Interlocked.Read(ref _packetsSent));
        }

        [TestMethod]
        public void DisposeShouldNotWaitForTheBlockedSend()
        {
            Assert.IsTrue(_disposeCompleted, "Dispose did not complete within 10 seconds.");
            Assert.IsLessThan(5000, _disposeDuration.TotalMilliseconds);
        }

        [TestMethod]
        public void BlockedSendShouldFailOnceTheSessionIsDisposed()
        {
            Assert.IsTrue(_senderCompleted, "The blocked send did not return after the session was disposed.");
            Assert.IsNotNull(_senderException);
            Assert.IsTrue(
                _senderException is SshConnectionException or System.Net.Sockets.SocketException or ObjectDisposedException,
                _senderException.ToString());
        }

        [TestMethod]
        public void IsConnectedShouldReturnFalse()
        {
            Assert.IsFalse(Session.IsConnected);
        }

        private void WaitUntilSenderIsBlocked()
        {
            // The sender is blocked when it makes no progress for a while.
            var previous = -1L;
            var deadline = Stopwatch.StartNew();

            while (deadline.Elapsed < TimeSpan.FromSeconds(20))
            {
                Thread.Sleep(500);

                var current = Interlocked.Read(ref _packetsSent);
                if (current == previous && _senderThread.IsAlive)
                {
                    return;
                }

                previous = current;
            }

            Assert.Fail("The sender never blocked.");
        }
    }
}
