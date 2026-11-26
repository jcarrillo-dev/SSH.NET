using System;
using System.Net.Sockets;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// When the message listener raises an error (here, a packet with a bad length), it wakes the operations that wait
    /// before it raises <see cref="Session.ErrorOccured"/> and closes the socket. An operation that fails then must see
    /// the session as not connected: otherwise whoever checks <see cref="Session.IsConnected"/> right after the error
    /// reuses a connection that is gone.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_ErrorRaised_IsConnected : SessionTest_ConnectedBase
    {
        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        private volatile bool _isDisconnectMessageReceived;
        private bool? _isConnectedWhenTheWaitFailed;
        private Exception _waitException;

        protected override void Act()
        {
            ServerListener.BytesReceived += (bytesReceived, _) =>
            {
                // SSH_MSG_DISCONNECT = 1
                if (bytesReceived.Length > 5 && bytesReceived[5] == 1)
                {
                    _isDisconnectMessageReceived = true;
                }
            };

            using var waitFailed = new ManualResetEventSlim();
            using var neverSignaled = new ManualResetEvent(initialState: false);

            // The handlers of ErrorOccured run after the waits are woken: this one holds the listener there until the
            // operation that waited has looked at the session.
            Session.ErrorOccured += (sender, e) => Assert.IsTrue(waitFailed.Wait(Bound), "The wait was not woken by the error.");

            var waiter = new Thread(() =>
                {
                    try
                    {
                        Session.WaitOnHandle(neverSignaled, Bound);
                    }
                    catch (Exception ex)
                    {
                        _waitException = ex;
                        _isConnectedWhenTheWaitFailed = Session.IsConnected;
                    }
                    finally
                    {
                        waitFailed.Set();
                    }
                });
            waiter.Start();

            var packet = new byte[] { 0x0a, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05 };
            _ = ServerSocket.Send(packet, 0, packet.Length, SocketFlags.None);

            Assert.IsTrue(waiter.Join(Bound), "The wait did not end.");
        }

        [TestMethod]
        public void TheWaitShouldHaveFailedWithTheErrorOfTheListener()
        {
            Assert.IsInstanceOfType<SshConnectionException>(_waitException);
        }

        // The error that IsConnected looks at does not keep Disconnect, which RaiseError calls after the handlers of
        // ErrorOccured, from telling the server why the session ends: it looks at the socket alone.
        [TestMethod]
        public void TheDisconnectMessageShouldStillReachTheServer()
        {
            Assert.IsTrue(SpinWait.SpinUntil(() => _isDisconnectMessageReceived, Bound), "No disconnect message reached the server after the error.");
        }

        [TestMethod]
        public void TheSessionShouldNotBeConnectedWhenTheWaitFailed()
        {
            Assert.IsFalse(_isConnectedWhenTheWaitFailed, "The session was still connected for an operation that the error had failed.");
        }
    }
}
