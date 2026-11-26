using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Messages.Connection;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Security.Cryptography;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// With a cipher that is not AEAD and a MAC that is not encrypt-then-MAC, the first block of each packet is decrypted
    /// before the rest, to read the length: it holds the start of the message in the clear (with AES, up to two bytes of
    /// the data of a channel), and it is decrypted in the receive buffer, which is pinned and cleared, not into an array of
    /// its own.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_FirstBlockIsDecryptedInPlace : SessionTest_ConnectedBase
    {
        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        private RecordingCipher _cipher;
        private byte[] _secret;

        protected override void Act()
        {
            _secret = Encoding.ASCII.GetBytes("s3cr3t-data-of-a-channel-0123456789-0123456789-0123456789-0123456789");
            using var received = new ManualResetEventSlim();
            Session.ChannelDataReceived += (sender, e) => received.Set();

            // The cipher of the server from now on: one that changes nothing, so that the server sends packets as they are.
            _cipher = new RecordingCipher();
            typeof(Session).GetField("_serverCipher", BindingFlags.NonPublic | BindingFlags.Instance).SetValue(Session, _cipher);

            // The listener may already be waiting for the next packet with the block size of no cipher: that packet is
            // one to ignore, and the next one is read with the block size of this cipher.
            var ignore = new IgnoreMessage(new byte[1]).GetPacket(RecordingCipher.BlockSize, null);
            _ = ServerSocket.Send(ignore, 4, ignore.Length - 4, SocketFlags.None);

            var data = new ChannelDataMessage(0, _secret).GetPacket(RecordingCipher.BlockSize, null);
            _ = ServerSocket.Send(data, 4, data.Length - 4, SocketFlags.None);

            Assert.IsTrue(received.Wait(Bound), "The data of the channel was not received.");
        }

        [TestMethod]
        public void NoArrayOfItsOwnShouldHoldTheStartOfTheMessage()
        {
            foreach (var plaintext in _cipher.Created)
            {
                Assert.IsLessThan(0, plaintext.AsSpan().IndexOf(_secret.AsSpan(0, 8)), "The first block of the packet was decrypted into an array of its own, with the start of the data of the channel in it.");
            }
        }

        private sealed class RecordingCipher : Cipher
        {
            public const byte BlockSize = 64;

            public List<byte[]> Created { get; } = [];

            public override byte MinimumSize
            {
                get { return BlockSize; }
            }

            public override byte[] Encrypt(byte[] input, int offset, int length)
            {
                return input.AsSpan(offset, length).ToArray();
            }

            public override byte[] Decrypt(byte[] input, int offset, int length)
            {
                var plaintext = input.AsSpan(offset, length).ToArray();

                lock (Created)
                {
                    Created.Add(plaintext);
                }

                return plaintext;
            }

            public override int Decrypt(byte[] input, int offset, int length, byte[] output, int outputOffset)
            {
                input.AsSpan(offset, length).CopyTo(output.AsSpan(outputOffset));
                return length;
            }
        }
    }
}
