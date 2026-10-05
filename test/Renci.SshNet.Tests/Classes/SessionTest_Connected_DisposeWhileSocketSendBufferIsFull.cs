using System;
using System.Diagnostics;
using System.Net.Sockets;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The server stops reading from the socket and the socket send buffer fills up, but no send is in progress
    /// when the session is disposed: the send of the disconnect message itself must not block forever.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_DisposeWhileSocketSendBufferIsFull : SessionTest_ConnectedBase
    {
        private readonly ManualResetEventSlim _serverReadsResumed = new ManualResetEventSlim(initialState: false);
        private volatile bool _serverReadsPaused;
        private Exception _fillException;
        private TimeSpan _disposeDuration;
        private bool _disposeCompleted;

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

            // Fill the socket send buffer without leaving a send in progress (the write lock is free afterwards):
            // the bytes written directly to the socket are never read by the server anyway.
            ClientSocket.Blocking = false;
            var data = new byte[16 * 1024];

            try
            {
                while (true)
                {
                    _ = ClientSocket.Send(data);
                }
            }
            catch (SocketException ex)
            {
                _fillException = ex;
            }
            finally
            {
                ClientSocket.Blocking = true;
            }

            var stopwatch = Stopwatch.StartNew();
            var dispose = new Thread(Session.Dispose) { IsBackground = true };
            dispose.Start();
            _disposeCompleted = dispose.Join(TimeSpan.FromSeconds(10));
            _disposeDuration = stopwatch.Elapsed;
        }

        [TestCleanup]
        public void ResumeServerReads()
        {
            // Let a send of the disconnect message that is still blocked (for example before the fix) complete,
            // so that the base cleanup can dispose the session.
            _serverReadsResumed.Set();
        }

        [TestMethod]
        public void SendBufferShouldHaveBeenFilled()
        {
            Assert.IsNotNull(_fillException);
            Assert.AreEqual(SocketError.WouldBlock, ((SocketException)_fillException).SocketErrorCode, _fillException.ToString());
        }

        [TestMethod]
        public void DisposeShouldNotBlockSendingTheDisconnectMessage()
        {
            Assert.IsTrue(_disposeCompleted, "Dispose did not complete within 10 seconds.");
            Assert.IsLessThan(5000, _disposeDuration.TotalMilliseconds);
        }

        [TestMethod]
        public void IsConnectedShouldReturnFalse()
        {
            Assert.IsFalse(Session.IsConnected);
        }
    }
}
