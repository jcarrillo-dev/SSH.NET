using System;
using System.Net;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A wait on a session that another thread disposed: a channel that opens while the client is disposed, or one that
    /// closes after the session was found connected. Dispose sets the wait handles of the session to null: the wait must
    /// fail as on a disposed session, or find it disconnected, and not with an <see cref="ArgumentNullException"/> for an
    /// element of the array of handles, which would hide its cause.
    /// </summary>
    [TestClass]
    public class SessionTest_Disposed_Wait : SessionTestBase
    {
        private Session _session;
        private ManualResetEvent _waitHandle;

        protected override void Act()
        {
            var connectionInfo = new ConnectionInfo(IPAddress.Loopback.ToString(), 8122, "user", new NoneAuthenticationMethod("user"))
            {
                Timeout = TimeSpan.FromSeconds(5)
            };
            _session = new Session(connectionInfo, ServiceFactoryMock.Object, SocketFactoryMock.Object);
            _waitHandle = new ManualResetEvent(initialState: false);

            _session.Dispose();
        }

        protected override void TearDown()
        {
            _waitHandle?.Dispose();
        }

        [TestMethod]
        public void WaitOnHandle_ShouldThrowObjectDisposedException()
        {
            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _session.WaitOnHandle(_waitHandle));
        }

        [TestMethod]
        public void WaitOnHandle_WithATimeout_ShouldThrowObjectDisposedException()
        {
            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => _session.WaitOnHandle(_waitHandle, TimeSpan.FromSeconds(1)));
        }

        [TestMethod]
        public void ISession_TryWait_ShouldReturnDisconnected()
        {
            Assert.AreEqual(WaitResult.Disconnected, ((ISession)_session).TryWait(_waitHandle, TimeSpan.FromSeconds(1)));
        }

        [TestMethod]
        public void ISession_TryWait_WithTheException_ShouldReturnDisconnected()
        {
            var result = ((ISession)_session).TryWait(_waitHandle, TimeSpan.FromSeconds(1), out var exception);

            Assert.AreEqual(WaitResult.Disconnected, result);
            Assert.IsNull(exception);
        }
    }
}
