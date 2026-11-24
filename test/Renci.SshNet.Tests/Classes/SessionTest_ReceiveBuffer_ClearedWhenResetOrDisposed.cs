using System;
using System.Net;
using System.Reflection;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Connection;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// What is left in the receive buffer of a session when it ends is a packet that was not received whole: its first
    /// block, decrypted to read its length, holds the start of a message in the clear (for channel data, its first
    /// bytes). Reusing the session for another connection and disposing it clear those bytes.
    /// </summary>
    [TestClass]
    public class SessionTest_ReceiveBuffer_ClearedWhenResetOrDisposed
    {
        private static readonly FieldInfo ReceiveBuffer = typeof(Session).GetField("_receiveBuffer", BindingFlags.NonPublic | BindingFlags.Instance)!;

        private static readonly byte[] PartialPacket = Encoding.ASCII.GetBytes("the start of a packet that never arrived whole");

        [TestMethod]
        public void Reset_ClearsTheBytesThatWereNotConsumed()
        {
            using var session = CreateSession();
            var array = LeavePartialPacket(session);

            _ = typeof(Session).GetMethod("Reset", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(session, null);

            Assert.AreEqual(0, ((System.Net.ArrayBuffer)ReceiveBuffer.GetValue(session)!).ActiveLength);
            Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept((byte)0), "Reset left the bytes of the partial packet in the receive buffer.");
        }

        [TestMethod]
        public void Dispose_ClearsTheBytesThatWereNotConsumed()
        {
            var session = CreateSession();
            var array = LeavePartialPacket(session);

            session.Dispose();

            Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept((byte)0), "Dispose left the bytes of the partial packet in the receive buffer.");
        }

        private static Session CreateSession()
        {
            var connectionInfo = new ConnectionInfo(IPAddress.Loopback.ToString(), 22, "user", new PasswordAuthenticationMethod("user", "password"));

            return new Session(connectionInfo, new Mock<IServiceFactory>(MockBehavior.Strict).Object, new Mock<ISocketFactory>(MockBehavior.Strict).Object);
        }

        // The receive buffer as the message listener leaves it when the connection ends in the middle of a packet.
        private static byte[] LeavePartialPacket(Session session)
        {
            var buffer = (System.Net.ArrayBuffer)ReceiveBuffer.GetValue(session)!;
            buffer.EnsureAvailableSpace(PartialPacket.Length);
            PartialPacket.CopyTo(buffer.AvailableSpan);
            buffer.Commit(PartialPacket.Length);
            ReceiveBuffer.SetValue(session, buffer);

            Assert.AreEqual(PartialPacket.Length, ((System.Net.ArrayBuffer)ReceiveBuffer.GetValue(session)!).ActiveLength);

            return buffer.DangerousGetUnderlyingBuffer();
        }
    }
}
