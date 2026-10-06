using System;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Messages;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A message that is not allowed during a key exchange must not be sent between SSH_MSG_KEXINIT and
    /// SSH_MSG_NEWKEYS, also when the sending thread had already checked that no key exchange was in progress
    /// before the server started a key re-exchange (RFC 4253, section 7.1). OpenSSH terminates the connection
    /// with "non-transport message received from peer during key exchange".
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_MessageSentWhileServerStartsKeyReExchange : SessionTest_ConnectingBase
    {
        protected override bool ServerSupportsStrictKex
        {
            get
            {
                return true;
            }
        }

        [TestMethod]
        public void MessageWaitingForTheWriteLock_ShouldNotBeSentBeforeTheKeyReExchangeCompletes()
        {
            Session.Connect();

            using var keyExchangeInitReceived = new ManualResetEventSlim(initialState: false);
            using var newKeysReceived = new ManualResetEventSlim(initialState: false);
            Session.KeyExchangeInitReceived += (sender, args) => keyExchangeInitReceived.Set();
            Session.NewKeysReceived += (sender, args) => newKeysReceived.Set();

            // Hold the write lock so that the sending thread passes the "key exchange in progress" check and then
            // waits for the lock, as when another message is being written to the socket.
            var writeLock = typeof(Session).GetField("_socketWriteLock", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(Session)!;
            Task send;
            int bytesReceivedBeforeSend;
            EnterLock(writeLock);
            try
            {
                bytesReceivedBeforeSend = ServerBytesReceivedRegister.Count;
                send = Task.Factory.StartNew(() => Session.SendMessage(new IgnoreMessage()), TaskCreationOptions.LongRunning);
                Thread.Sleep(300);

                // Key re-exchange initiated by the server while the message waits for the lock.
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

                Assert.IsTrue(keyExchangeInitReceived.Wait(TimeSpan.FromSeconds(5)), "SSH_MSG_KEXINIT of the key re-exchange was not processed.");
            }
            finally
            {
                ExitLock(writeLock);
            }

            Assert.IsFalse(send.Wait(TimeSpan.FromMilliseconds(500)), "The message was sent during the key re-exchange.");
            Assert.AreEqual(bytesReceivedBeforeSend, ServerBytesReceivedRegister.Count, "The server received data during the key re-exchange.");

            SendWithMac(new NewKeysMessage());
            ServerOutboundPacketSequence = 0;

            Assert.IsTrue(newKeysReceived.Wait(TimeSpan.FromSeconds(5)), "SSH_MSG_NEWKEYS of the key re-exchange was not processed.");
            Assert.IsTrue(send.Wait(TimeSpan.FromSeconds(5)), "The message was not sent after the key re-exchange.");
            Assert.IsTrue(Session.IsConnected);
            Assert.IsEmpty(ErrorOccurredRegister, ErrorOccurredRegister.AsString());
        }

        private static void EnterLock(object writeLock)
        {
#if NET9_0_OR_GREATER
            ((Lock)writeLock).Enter();
#else
            Monitor.Enter(writeLock);
#endif
        }

        private static void ExitLock(object writeLock)
        {
#if NET9_0_OR_GREATER
            ((Lock)writeLock).Exit();
#else
            Monitor.Exit(writeLock);
#endif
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
