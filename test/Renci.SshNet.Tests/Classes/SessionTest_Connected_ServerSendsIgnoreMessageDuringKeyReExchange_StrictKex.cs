using System;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Messages;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// Strict key exchange only applies its "terminate on any unexpected message" rule to the initial key
    /// exchange (https://github.com/openssh/openssh-portable/blob/master/PROTOCOL, 1.9, and
    /// https://datatracker.ietf.org/doc/draft-miller-sshm-strict-kex/); OpenSSH sends
    /// SSH_MSG_IGNORE between SSH_MSG_KEXINIT and SSH_MSG_NEWKEYS in a key re-exchange. The sequence numbers
    /// are still reset after every SSH_MSG_NEWKEYS.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_ServerSendsIgnoreMessageDuringKeyReExchange_StrictKex : SessionTest_ConnectingBase
    {
        protected override bool ServerSupportsStrictKex
        {
            get
            {
                return true;
            }
        }

        [TestMethod]
        public void IgnoreMessageBetweenKexInitAndNewKeys_ShouldNotDisconnect()
        {
            ReExchangeKeysAndSendIgnoreAfterwards(sendIgnoreDuringKeyExchange: true);
        }

        [TestMethod]
        public void NoMessageBetweenKexInitAndNewKeys_ShouldNotDisconnect()
        {
            ReExchangeKeysAndSendIgnoreAfterwards(sendIgnoreDuringKeyExchange: false);
        }

        private void ReExchangeKeysAndSendIgnoreAfterwards(bool sendIgnoreDuringKeyExchange)
        {
            Session.Connect();

            using var newKeysReceived = new ManualResetEventSlim(initialState: false);
            using var ignoreReceivedAfterNewKeys = new ManualResetEventSlim(initialState: false);
            Session.NewKeysReceived += (sender, args) => newKeysReceived.Set();
            Session.IgnoreReceived += (sender, args) =>
                {
                    if (newKeysReceived.IsSet)
                    {
                        ignoreReceivedAfterNewKeys.Set();
                    }
                };

            // Key re-exchange initiated by the server.
            SendWithMac(new KeyExchangeInitMessage
            {
                CompressionAlgorithmsClientToServer = new string[0],
                CompressionAlgorithmsServerToClient = new string[0],
                EncryptionAlgorithmsClientToServer = new string[0],
                EncryptionAlgorithmsServerToClient = new string[0],
                KeyExchangeAlgorithms = Session.ConnectionInfo.CurrentKeyExchangeAlgorithm is { } algorithm ? [algorithm, "kex-strict-s-v00@openssh.com"] : [],
                LanguagesClientToServer = new string[0],
                LanguagesServerToClient = new string[0],
                MacAlgorithmsClientToServer = new string[0],
                MacAlgorithmsServerToClient = new string[0],
                ServerHostKeyAlgorithms = new string[0]
            });

            if (sendIgnoreDuringKeyExchange)
            {
                SendWithMac(new IgnoreMessage());
            }

            SendWithMac(new NewKeysMessage());
            ServerOutboundPacketSequence = 0;

            Assert.IsTrue(newKeysReceived.Wait(TimeSpan.FromSeconds(5)), "SSH_MSG_NEWKEYS of the key re-exchange was not processed.");

            // The sequence number restarts from zero after SSH_MSG_NEWKEYS.
            SendWithMac(new IgnoreMessage());

            Assert.IsTrue(ignoreReceivedAfterNewKeys.Wait(TimeSpan.FromSeconds(5)), "SSH_MSG_IGNORE after the key re-exchange was not processed.");
            Assert.IsTrue(Session.IsConnected);
            Assert.IsEmpty(ErrorOccurredRegister, ErrorOccurredRegister.AsString());
        }

        // The server MAC set up by SessionTest_ConnectingBase is an unkeyed SHA-256 of the sequence number and
        // the unencrypted packet.
        private void SendWithMac(Message message)
        {
            var packet = message.GetPacket(8, null);
            packet[0] = (byte)(ServerOutboundPacketSequence >> 24);
            packet[1] = (byte)(ServerOutboundPacketSequence >> 16);
            packet[2] = (byte)(ServerOutboundPacketSequence >> 8);
            packet[3] = (byte)ServerOutboundPacketSequence;

            var hash = SHA256.HashData(packet);

            var data = new byte[packet.Length - 4 + hash.Length];
            Array.Copy(packet, 4, data, 0, packet.Length - 4);
            Array.Copy(hash, 0, data, packet.Length - 4, hash.Length);

            _ = ServerSocket.Send(data, 0, data.Length, SocketFlags.None);

            ServerOutboundPacketSequence++;
        }
    }
}
