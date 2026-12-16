using System;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The server closes the connection with an SSH_MSG_DISCONNECT while the client connects, and the token is canceled once that
    /// failure reached the thread that connects (<see cref="Session.ConnectFailingForTesting"/>): the connect fails with the
    /// disconnect of the server, with its description as it came, not with an <see cref="OperationCanceledException"/>. The
    /// server gives the reason of a lost connection, the one that closing the socket also gives: the description is what
    /// tells that the server decided it.
    /// </summary>
    [TestClass]
    public class SessionTest_ConnectAsync_CanceledAfterServerDisconnect : SessionTest_ConnectingBase
    {
        private const string Description = "cerrada por el servidor: contraseña\n";

        protected override void ActionBeforeKexInit()
        {
            var disconnect = new DisconnectMessage(DisconnectReason.ConnectionLost, Description).GetPacket(8, null);
            _ = ServerSocket.Send(disconnect, 4, disconnect.Length - 4, SocketFlags.None);
            ServerOutboundPacketSequence++;
        }

        [TestMethod]
        public async Task ConnectAsync_ServerDisconnectWithTheTokenCanceled_ThrowsTheDisconnect()
        {
            using var cancellationTokenSource = new CancellationTokenSource();
            Session.ConnectFailingForTesting = cancellationTokenSource.Cancel;

            var exception = await Assert.ThrowsExactlyAsync<SshConnectionException>(() => Session.ConnectAsync(cancellationTokenSource.Token));

            Assert.AreEqual(DisconnectReason.ConnectionLost, exception.DisconnectReason);
            Assert.AreEqual(Description, exception.DisconnectDescription);
            Assert.IsTrue(cancellationTokenSource.IsCancellationRequested);
            Assert.IsFalse(Session.IsConnected);
        }
    }
}
