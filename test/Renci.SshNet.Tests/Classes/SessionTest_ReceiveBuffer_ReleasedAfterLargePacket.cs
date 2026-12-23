using System;
using System.Net;
using System.Reflection;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Connection;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The array that a packet larger than the data of a channel made the receive buffer grow to is replaced once the packet
    /// has been processed, as soon as what was received after it fits in an array of the usual length (64 KB): never
    /// before, because what was received must not be lost.
    /// </summary>
    [TestClass]
    public class SessionTest_ReceiveBuffer_ReleasedAfterLargePacket
    {
        private const int UsualLength = 64 * 1024;
        private const int LargePacketLength = 200 * 1024;

        private static readonly FieldInfo ReceiveBufferField = GetField("_receiveBuffer");

        [TestMethod]
        [DataRow(0)]
        [DataRow(1000)]
        [DataRow(UsualLength)]
        public void WhatFollowsThePacketFits_TheArrayIsReplacedAndNothingIsLost(int pendingLength)
        {
            using var session = CreateSession();
            var pending = CreatePending(pendingLength);
            var large = ReceiveLargePacket(session, pending);

            ClearProcessedPacket(session);

            Assert.AreEqual(UsualLength, ReceiveBuffer(session).Capacity);
            CollectionAssert.AreEqual(pending, ReceiveBuffer(session).ActiveSpan.ToArray());
            Assert.AreEqual(-1, large.AsSpan().IndexOfAnyExcept((byte)0), "The array of the large packet was released with data in it.");
        }

        [TestMethod]
        public void WhatFollowsThePacketDoesNotFit_TheArrayIsKeptUntilItDoes()
        {
            using var session = CreateSession();
            var pending = CreatePending(UsualLength + 10);
            var large = ReceiveLargePacket(session, pending);

            ClearProcessedPacket(session);

            Assert.AreSame(large, ReceiveBuffer(session).DangerousGetUnderlyingBuffer());
            CollectionAssert.AreEqual(pending, ReceiveBuffer(session).ActiveSpan.ToArray());

            // The next packet, of 10 bytes.
            Process(session, 10);
            ClearProcessedPacket(session);

            Assert.AreEqual(UsualLength, ReceiveBuffer(session).Capacity);
            CollectionAssert.AreEqual(pending.AsSpan(10).ToArray(), ReceiveBuffer(session).ActiveSpan.ToArray());
        }

        private static Session CreateSession()
        {
            var connectionInfo = new ConnectionInfo(IPAddress.Loopback.ToString(), 22, "user", new PasswordAuthenticationMethod("user", "password"));

            return new Session(connectionInfo, new Mock<IServiceFactory>(MockBehavior.Strict).Object, new Mock<ISocketFactory>(MockBehavior.Strict).Object);
        }

        private static byte[] CreatePending(int length)
        {
            var pending = new byte[length];

            for (var i = 0; i < length; i++)
            {
                pending[i] = (byte)(1 + (i % 251));
            }

            return pending;
        }

        // The receive buffer as ReceiveMessage leaves it when it returns a large packet, with other bytes received after it.
        private static byte[] ReceiveLargePacket(Session session, byte[] pending)
        {
            var buffer = new System.Net.ArrayBuffer(LargePacketLength + (100 * 1024));
            buffer.AvailableSpan.Slice(0, LargePacketLength).Fill((byte)'p');
            pending.CopyTo(buffer.AvailableSpan.Slice(LargePacketLength));
            buffer.Commit(LargePacketLength + pending.Length);
            ReceiveBufferField.SetValue(session, buffer);
            Process(session, LargePacketLength);

            return buffer.DangerousGetUnderlyingBuffer();
        }

        private static void Process(Session session, int packetLength)
        {
            var buffer = ReceiveBuffer(session);
            GetField("_processedPacketOffset").SetValue(session, buffer.ActiveStartOffset);
            GetField("_processedPacketLength").SetValue(session, packetLength);
            buffer.Discard(packetLength);
            ReceiveBufferField.SetValue(session, buffer);
        }

        private static void ClearProcessedPacket(Session session)
        {
            _ = typeof(Session).GetMethod("ClearProcessedPacket", BindingFlags.NonPublic | BindingFlags.Instance).Invoke(session, null);
        }

        private static System.Net.ArrayBuffer ReceiveBuffer(Session session)
        {
            return (System.Net.ArrayBuffer)ReceiveBufferField.GetValue(session);
        }

        private static FieldInfo GetField(string name)
        {
            return typeof(Session).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance);
        }
    }
}
