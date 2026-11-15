#if NET
using System;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Messages.Connection;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The packets are decrypted in the receive buffer and built in the send buffer before they are encrypted: if the
    /// garbage collector moved one of those arrays while it holds a packet in the clear, the old copy would stay in
    /// the memory it leaves behind, out of reach of any clearing. They are pinned, also after they grow.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_BuffersArePinned : SessionTest_ConnectedBase
    {
        private byte[] _witness;
        private byte[] _initialReceiveBuffer;
        private byte[] _initialSendBuffer;
        private ManualResetEventSlim _messageReceived;

        protected override void SetupData()
        {
            _witness = PinnedArrayAssert.CreateWitness();

            base.SetupData();

            _messageReceived = new ManualResetEventSlim();
        }

        protected override void Act()
        {
            _initialReceiveBuffer = ReceiveBuffer();
            _initialSendBuffer = SendBuffer();

            Session.ChannelDataReceived += (sender, e) => _messageReceived.Set();

            // Larger than either buffer: both have to grow.
            var data = new byte[20000];

            var packet = new ChannelDataMessage(0, data).GetPacket(8, null);
            _ = ServerSocket.Send(packet, 4, packet.Length - 4, SocketFlags.None);

            Assert.IsTrue(_messageReceived.Wait(TimeSpan.FromSeconds(10)), "The message was not received.");

            Session.SendMessage(new ChannelDataMessage(0, data));
        }

        [TestMethod]
        public void TheReceiveBufferShouldBePinned()
        {
            PinnedArrayAssert.IsPinned(_initialReceiveBuffer, _witness, "The receive buffer is not pinned.");
        }

        [TestMethod]
        public void TheReceiveBufferShouldBePinnedAfterItGrows()
        {
            Assert.AreNotSame(_initialReceiveBuffer, ReceiveBuffer(), "The receive buffer was expected to grow in this test.");
            PinnedArrayAssert.IsPinned(ReceiveBuffer(), _witness, "The array of the receive buffer after it grew is not pinned.");
        }

        [TestMethod]
        public void TheSendBufferShouldBePinned()
        {
            PinnedArrayAssert.IsPinned(_initialSendBuffer, _witness, "The send buffer is not pinned.");
        }

        [TestMethod]
        public void TheSendBufferShouldBePinnedAfterItGrows()
        {
            Assert.AreNotSame(_initialSendBuffer, SendBuffer(), "The send buffer was expected to grow in this test.");
            PinnedArrayAssert.IsPinned(SendBuffer(), _witness, "The array of the send buffer after it grew is not pinned.");
        }

        [TestMethod]
        public void TheSessionShouldStillBeConnected()
        {
            Assert.IsTrue(Session.IsConnected);
            Assert.IsEmpty(ErrorOccurredRegister);
        }

        private byte[] ReceiveBuffer()
        {
            var buffer = (System.Net.ArrayBuffer)typeof(Session).GetField("_receiveBuffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(Session)!;
            return buffer.DangerousGetUnderlyingBuffer();
        }

        private byte[] SendBuffer()
        {
            return (byte[])typeof(Session).GetField("_sendBuffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(Session)!;
        }
    }
}
#endif
