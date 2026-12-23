using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Compression;
using Renci.SshNet.Messages.Connection;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The server of OpenSSH simulates the echo of a terminal that has it turned off: for each write to the terminal it sends
    /// an SSH_MSG_IGNORE as long as what the terminal took, which may be more than the data of a channel that we accept in
    /// a packet (64 KB). The packets of an authenticated session are received up to the limit of OpenSSH, 256 KB.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_ServerSendsLargePacket : SessionTest_ConnectedBase
    {
        // PACKET_MAX_SIZE in packet.h of OpenSSH, for the value of the "packet length" field.
        private const int OpenSshMaximumPacketLength = 256 * 1024;

        private static readonly byte[] Block = Encoding.ASCII.GetBytes("s3cr3t-data-0123");

        protected override void Act()
        {
        }

        [TestMethod]
        [DataRow(100 * 1024)]
        [DataRow(OpenSshMaximumPacketLength)]
        public void AnIgnoreMessageUpToTheLimitShouldBeReceivedAndTheSessionGoOn(int packetLength)
        {
            using var received = new ManualResetEventSlim();
            byte[] data = null;
            Session.ChannelDataReceived += (sender, e) =>
                {
                    data = e.Message.Data.AsSpan(e.Message.Offset, e.Message.Size).ToArray();
                    received.Set();
                };

            LargePacket.Send(ServerSocket, LargePacket.CreateIgnore(packetLength));
            LargePacket.Send(ServerSocket, new ChannelDataMessage(0, Block));

            Assert.IsTrue(received.Wait(LargePacket.Bound), "The message after the large packet was not received. " + ErrorOccurredRegister.AsString());
            CollectionAssert.AreEqual(Block, data);
            Assert.IsTrue(Session.IsConnected);
            Assert.IsEmpty(ErrorOccurredRegister, ErrorOccurredRegister.AsString());
        }

        [TestMethod]
        public void ALongerPacketShouldBeRejectedByItsLength()
        {
            using var error = new ManualResetEventSlim();
            Session.ErrorOccured += (sender, e) => error.Set();

            LargePacket.SendStart(ServerSocket, OpenSshMaximumPacketLength + 1);

            Assert.IsTrue(error.Wait(LargePacket.Bound), "The packet was not rejected.");
            LargePacket.AssertRejected(ErrorOccurredRegister, OpenSshMaximumPacketLength + 1);
        }

        // With compression, a packet expands to a message that may be a thousand times larger: the limit does not grow.
        [TestMethod]
        public void WithCompressionTheLimitShouldBeTheOneOfTheChannelData()
        {
            using var error = new ManualResetEventSlim();
            Session.ErrorOccured += (sender, e) => error.Set();
            using var decompressor = new ZlibOpenSsh();
            typeof(Session).GetField("_serverDecompression", BindingFlags.NonPublic | BindingFlags.Instance).SetValue(Session, decompressor);

            LargePacket.Send(ServerSocket, LargePacket.CreateIgnore(LargePacket.ChannelDataMaximumPacketLength));
            LargePacket.SendStart(ServerSocket, LargePacket.ChannelDataMaximumPacketLength + 1);

            Assert.IsTrue(error.Wait(LargePacket.Bound), "The packet was not rejected.");
            LargePacket.AssertRejected(ErrorOccurredRegister, LargePacket.ChannelDataMaximumPacketLength + 1);
        }

        // The receive buffer lives as long as the session: the array that a large packet needs is cleared and released once the
        // packet has been processed, and what was received after the packet is not lost.
        [TestMethod]
        public void TheArrayOfALargePacketShouldBeClearedAndReleasedOnceProcessed()
        {
            const int SmallMessages = 200;

            using var received = new ManualResetEventSlim();
            byte[] arrayOfTheLargePacket = null;
            var isLargeMessageIntact = false;
            var smallMessages = new List<string>();
            var large = new byte[200 * 1024];

            for (var i = 0; i < large.Length; i += Block.Length)
            {
                Block.CopyTo(large, i);
            }

            Session.ChannelDataReceived += (sender, e) =>
                {
                    var data = e.Message.Data.AsSpan(e.Message.Offset, e.Message.Size);

                    if (data.Length == large.Length)
                    {
                        arrayOfTheLargePacket = ReceiveBuffer();
                        isLargeMessageIntact = data.SequenceEqual(large);
                        return;
                    }

                    smallMessages.Add(Encoding.ASCII.GetString(data.ToArray()));

                    if (smallMessages.Count == SmallMessages)
                    {
                        received.Set();
                    }
                };

            // The first one makes the buffer larger than what the second one needs, which leaves room for what follows it.
            LargePacket.Send(ServerSocket, LargePacket.CreateIgnore(120 * 1024));

            var packets = new List<byte>(LargePacket.CreateChannelData(large));
            var expected = new List<string>();

            for (var i = 0; i < SmallMessages; i++)
            {
                expected.Add("message " + i.ToString(System.Globalization.CultureInfo.InvariantCulture));
                packets.AddRange(LargePacket.CreateChannelData(Encoding.ASCII.GetBytes(expected[i])));
            }

            LargePacket.Send(ServerSocket, packets.ToArray());

            Assert.IsTrue(received.Wait(LargePacket.Bound), "The messages were not received. " + ErrorOccurredRegister.AsString());
            Assert.IsTrue(isLargeMessageIntact, "The data of the large packet changed.");
            CollectionAssert.AreEqual(expected, smallMessages);
            Assert.IsGreaterThan(large.Length, arrayOfTheLargePacket.Length);
            Assert.AreEqual(-1, arrayOfTheLargePacket.AsSpan().IndexOfAnyExcept((byte)0), "The array of the large packet was released with data in it.");
            Assert.IsLessThanOrEqualTo(128 * 1024, ReceiveBuffer().Length, "The array of the large packet was kept.");
        }

        private byte[] ReceiveBuffer()
        {
            var buffer = (System.Net.ArrayBuffer)typeof(Session).GetField("_receiveBuffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(Session);
            return buffer.DangerousGetUnderlyingBuffer();
        }
    }

    /// <summary>
    /// Until the user is authenticated (the host key may not even have been checked), the limit of a packet stays at what
    /// the data of a channel needs: only a server with an open terminal sends the larger ones.
    /// </summary>
    [TestClass]
    public class SessionTest_Connecting_ServerSendsLargePacketBeforeAuthentication : SessionTest_ConnectedBase
    {
        protected override void Act()
        {
        }

        protected override void ClientAuthentication_Callback()
        {
            using var error = new ManualResetEventSlim();
            Session.ErrorOccured += SetError;

            LargePacket.Send(ServerSocket, LargePacket.CreateIgnore(LargePacket.ChannelDataMaximumPacketLength));
            LargePacket.SendStart(ServerSocket, LargePacket.ChannelDataMaximumPacketLength + 1);

            // The authentication does not end until the packet has been rejected (or accepted: then the test fails).
            _ = error.Wait(LargePacket.Bound);
            Session.ErrorOccured -= SetError;

            void SetError(object sender, ExceptionEventArgs e)
            {
                error.Set();
            }
        }

        [TestMethod]
        public void ThePacketShouldBeRejectedByItsLength()
        {
            LargePacket.AssertRejected(ErrorOccurredRegister, LargePacket.ChannelDataMaximumPacketLength + 1);
        }
    }

    internal static class LargePacket
    {
        /// <summary>
        /// The largest "packet length" that is accepted for the data of a channel: 64 KB and 3000 bytes, less the field itself.
        /// </summary>
        public const int ChannelDataMaximumPacketLength = (64 * 1024) + 3000 - 4;

        public static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        private const byte PaddingLength = 4;

        public static byte[] CreateIgnore(int packetLength)
        {
            // The type of the message and the length of the data, before the data.
            return Create(packetLength, IgnoreMessageNumber, packetLength - 1 - PaddingLength - 5);
        }

        public static byte[] CreateChannelData(byte[] data)
        {
            var packet = new ChannelDataMessage(0, data).GetBytes();
            var result = new byte[4 + 1 + packet.Length + PaddingLength];
            BinaryPrimitives.WriteInt32BigEndian(result, result.Length - 4);
            result[4] = PaddingLength;
            packet.CopyTo(result, 5);
            return result;
        }

        public static void Send(Socket socket, ChannelDataMessage message)
        {
            Send(socket, CreateChannelData(message.Data));
        }

        public static void Send(Socket socket, byte[] packet)
        {
            var sent = 0;

            while (sent < packet.Length)
            {
                sent += socket.Send(packet, sent, packet.Length - sent, SocketFlags.None);
            }
        }

        // Only the start: the length is enough to reject the packet, and the session closes the connection.
        public static void SendStart(Socket socket, int packetLength)
        {
            Send(socket, Create(packetLength, IgnoreMessageNumber, packetLength - 1 - PaddingLength - 5).AsSpan(0, 16).ToArray());
        }

        public static void AssertRejected(IList<ExceptionEventArgs> errors, int packetLength)
        {
            Assert.HasCount(1, errors, errors.AsString());

            var exception = Assert.IsInstanceOfType<SshConnectionException>(errors[0].Exception);
            Assert.AreEqual(DisconnectReason.ProtocolError, exception.DisconnectReason);
            Assert.AreEqual("Bad packet length: " + packetLength.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".", exception.Message);
        }

        private const byte IgnoreMessageNumber = 2;

        private static byte[] Create(int packetLength, byte messageNumber, int dataLength)
        {
            var packet = new byte[4 + packetLength];
            BinaryPrimitives.WriteInt32BigEndian(packet, packetLength);
            packet[4] = PaddingLength;
            packet[5] = messageNumber;
            BinaryPrimitives.WriteInt32BigEndian(packet.AsSpan(6), dataLength);
            packet.AsSpan(10, dataLength).Fill((byte)'i');
            return packet;
        }
    }
}
