using System;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Messages.Connection;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The receive buffer of the session is decrypted in place and lives as long as the session: a message must
    /// stay intact while it is processed (it references the buffer) and be cleared afterwards.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_ReceivedMessageIsClearedAfterProcessing : SessionTest_ConnectedBase
    {
        private byte[] _secret;
        private byte[] _receiveBufferBefore;
        private byte[] _dataSeenByTheHandler;
        private bool _wasInTheReceiveBufferWhileProcessed;
        private ManualResetEventSlim _secondMessageReceived;

        protected override void SetupData()
        {
            base.SetupData();

            _secret = CreateSecret();
            _secondMessageReceived = new ManualResetEventSlim();
        }

        protected virtual byte[] CreateSecret()
        {
            return Encoding.ASCII.GetBytes("s3cr3t-data-of-a-channel-0123456789-0123456789-0123456789");
        }

        protected byte[] ReceiveBufferBefore
        {
            get { return _receiveBufferBefore; }
        }

        protected override void Act()
        {
            var received = 0;

            _receiveBufferBefore = ReceiveBuffer();

            Session.ChannelDataReceived += (sender, e) =>
                {
                    if (Interlocked.Increment(ref received) == 1)
                    {
                        _dataSeenByTheHandler = e.Message.Data.AsSpan(e.Message.Offset, e.Message.Size).ToArray();
                        _wasInTheReceiveBufferWhileProcessed = ReceiveBuffer().AsSpan().IndexOf(_secret) >= 0;
                    }
                    else
                    {
                        // The first message has been fully processed when the second one is delivered.
                        _secondMessageReceived.Set();
                    }
                };

            var first = new ChannelDataMessage(0, _secret).GetPacket(8, null);
            _ = ServerSocket.Send(first, 4, first.Length - 4, SocketFlags.None);

            var second = new ChannelDataMessage(0, new byte[] { (byte)'x' }).GetPacket(8, null);
            _ = ServerSocket.Send(second, 4, second.Length - 4, SocketFlags.None);

            Assert.IsTrue(_secondMessageReceived.Wait(TimeSpan.FromSeconds(10)), "The messages were not received.");
        }

        [TestMethod]
        public void TheHandlerShouldHaveSeenTheDataInTheReceiveBuffer()
        {
            CollectionAssert.AreEqual(_secret, _dataSeenByTheHandler);
            Assert.IsTrue(_wasInTheReceiveBufferWhileProcessed, "The message did not reference the receive buffer: this test would prove nothing.");
        }

        [TestMethod]
        public void TheProcessedMessageShouldNotBeLeftInTheReceiveBuffer()
        {
            Assert.IsTrue(ReceiveBuffer().AsSpan().IndexOf(_secret) < 0, "The data of the processed message is still in the receive buffer.");
            Assert.IsTrue(ReceiveBuffer().AsSpan().IndexOf(_secret.AsSpan(_secret.Length - 16)) < 0, "Part of the data of the processed message is still in the receive buffer.");
        }

        [TestMethod]
        public void TheSessionShouldStillBeConnected()
        {
            Assert.IsTrue(Session.IsConnected);
            Assert.IsEmpty(ErrorOccurredRegister);
        }

        protected byte[] ReceiveBuffer()
        {
            var buffer = (System.Net.ArrayBuffer)typeof(Session).GetField("_receiveBuffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(Session)!;
            return buffer.DangerousGetUnderlyingBuffer();
        }
    }
    /// <summary>
    /// A message that does not fit in the receive buffer makes it grow while the message is received: the array
    /// that is abandoned must not keep the part that had already been received.
    /// </summary>
    [TestClass]
    public class SessionTest_Connected_ReceivedMessageLargerThanTheReceiveBufferIsClearedAfterProcessing : SessionTest_Connected_ReceivedMessageIsClearedAfterProcessing
    {
        private static readonly byte[] Block = Encoding.ASCII.GetBytes("s3cr3t-data-0123");

        protected override byte[] CreateSecret()
        {
            var secret = new byte[20000];

            for (var i = 0; i < secret.Length; i += Block.Length)
            {
                Block.CopyTo(secret, i);
            }

            return secret;
        }

        [TestMethod]
        public void TheAbandonedArrayOfTheReceiveBufferShouldNotHoldTheMessage()
        {
            Assert.AreNotSame(ReceiveBufferBefore, ReceiveBuffer(), "The receive buffer was expected to grow in this test.");
            Assert.IsTrue(ReceiveBufferBefore.AsSpan().IndexOf(Block) < 0, "The array abandoned when the receive buffer grew still holds part of the message.");
        }
    }
}
