using System;
using System.Buffers.Binary;
#if NET
using System.Linq;
#endif
using System.Reflection;
#if NET
using System.Threading.Tasks;
#endif

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Sftp;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// What the SFTP session keeps of a packet that has not arrived whole (the start of an answer with the data of a
    /// file, when the transfer is cut) is cleared when the session is disposed; and the copies of a file stream through a
    /// buffer below the size of the large object heap go through pinned arrays.
    /// </summary>
    public partial class SftpClientTest_ReadFile
    {
        [TestMethod]
        public void Dispose_ThePartOfAPacketThatTheSessionKeeps_IsCleared()
        {
            Connect(FileOfLength(10000));
            var session = (SftpSession)_client.SftpSession;

            // The start of an answer with 5000 bytes of a file: its length, its type, its id and 100 of its bytes.
            var partial = new byte[4 + 1 + 4 + 4 + 100];
            BinaryPrimitives.WriteUInt32BigEndian(partial, 5000);
            partial[4] = (byte)SftpMessageTypes.Data;
            partial.AsSpan(13).Fill(0x41);
            _server.SendRaw(partial);

            var buffer = ((System.Net.ArrayBuffer)typeof(SftpSession).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(session)).DangerousGetUnderlyingBuffer();
            Assert.AreNotEqual(-1, buffer.AsSpan().IndexOf((byte)0x41), "The part of the packet is not in the buffer of the session: this test would prove nothing.");

            _client.Dispose();

            Assert.AreEqual(-1, buffer.AsSpan().IndexOfAnyExcept((byte)0), "The part of the packet with the data of the file is still in the buffer of the session.");
        }

        [TestMethod]
        public void Dispose_TheCloseOfTheChannelThrows_ThePartOfAPacketThatTheSessionKeeps_IsCleared()
        {
            Connect(FileOfLength(10000));
            var session = (SftpSession)_client.SftpSession;

            var partial = new byte[4 + 1 + 4 + 4 + 100];
            BinaryPrimitives.WriteUInt32BigEndian(partial, 5000);
            partial[4] = (byte)SftpMessageTypes.Data;
            partial.AsSpan(13).Fill(0x41);
            _server.SendRaw(partial);

            var buffer = ((System.Net.ArrayBuffer)typeof(SftpSession).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(session)).DangerousGetUnderlyingBuffer();
            Assert.AreNotEqual(-1, buffer.AsSpan().IndexOf((byte)0x41), "The part of the packet is not in the buffer of the session: this test would prove nothing.");

            // Closing the channel of the session fails, as when the connection is lost meanwhile.
            _server.ChannelCloseFailure = new SshConnectionException("The connection was lost.");

            _ = Assert.ThrowsExactly<SshConnectionException>(session.Dispose);

            Assert.AreEqual(-1, buffer.AsSpan().IndexOfAnyExcept((byte)0), "The part of the packet with the data of the file is still in the buffer of the session.");
        }

#if NET
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task CopyTo_WithABufferBelowTheLargeObjectSize_TheArraysThatTheDestinationGets_ArePinned(bool isAsync)
        {
            var file = FileOfLength(30000);
            Connect(file);
            var witness = Renci.SshNet.Tests.Common.PinnedArrayAssert.CreateWitness();
            using var output = new CapturingStream();

            using (var stream = _client.OpenRead(Path))
            {
                if (isAsync)
                {
                    await stream.CopyToAsync(output, 4096);
                }
                else
                {
                    stream.CopyTo(output, 4096);
                }
            }

            CollectionAssert.AreEqual(file, output.Content.ToArray());

            foreach (var array in output.Arrays.Distinct())
            {
                Renci.SshNet.Tests.Common.PinnedArrayAssert.IsPinned(array, witness, "The destination got an array that is not pinned.");
            }

            AssertCleared(output);
        }
#endif
    }
}
