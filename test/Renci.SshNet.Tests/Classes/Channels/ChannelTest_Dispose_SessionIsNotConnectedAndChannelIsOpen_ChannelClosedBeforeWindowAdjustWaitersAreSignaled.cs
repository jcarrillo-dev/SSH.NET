using System;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Channels;

namespace Renci.SshNet.Tests.Classes.Channels
{
    /// <summary>
    /// A SendData waiting for the server to adjust an exhausted window checks, under the lock of the window, that the
    /// channel is open before each wait. Closing the channel wakes the waiting senders under that lock, and must mark
    /// the channel closed before doing so: a sender that checked the channel between the two would otherwise reset
    /// the wait handle and wait again, for a signal that no one gives anymore.
    /// </summary>
    /// <remarks>
    /// The interleaving cannot be produced through the public surface of the channel, so the test holds the lock of
    /// the window, as a sender that checks the channel does, while the channel is disposed: the channel must already
    /// be marked closed when Close blocks on that lock.
    /// </remarks>
    [TestClass]
    public class ChannelTest_Dispose_SessionIsNotConnectedAndChannelIsOpen_ChannelClosedBeforeWindowAdjustWaitersAreSignaled : ChannelTestBase
    {
        private static readonly TimeSpan IsOpenTimeout = TimeSpan.FromSeconds(2);
        private static readonly TimeSpan DisposeTimeout = TimeSpan.FromSeconds(5);

        private uint _localChannelNumber;
        private uint _localWindowSize;
        private uint _localPacketSize;
        private uint _remoteChannelNumber;
        private uint _remotePacketSize;
        private ChannelStub _channel;
        private bool _isClosedWhileWindowLockIsHeld;
        private bool _isDisposeCompleted;

        protected override void SetupData()
        {
            var random = new Random();

            _localChannelNumber = (uint)random.Next(0, int.MaxValue);
            _localWindowSize = (uint)random.Next(0, int.MaxValue);
            _localPacketSize = (uint)random.Next(0, int.MaxValue);
            _remoteChannelNumber = (uint)random.Next(0, int.MaxValue);
            _remotePacketSize = (uint)random.Next(1000, int.MaxValue);
        }

        protected override void SetupMocks()
        {
            // The session is lost: Close marks the channel closed without sending any message.
            SessionMock.Setup(p => p.IsConnected).Returns(false);
        }

        protected override void Arrange()
        {
            base.Arrange();

            _channel = new ChannelStub(SessionMock.Object, _localChannelNumber, _localWindowSize, _localPacketSize);
            _channel.InitializeRemoteChannelInfo(_remoteChannelNumber, remoteWindowSize: 0, _remotePacketSize);
            _channel.SetIsOpen(true);
        }

        protected override void Act()
        {
            var windowLock = typeof(Channel).GetField("_serverWindowSizeLock", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(_channel);
            Task dispose;

            EnterLock(windowLock);
            try
            {
                dispose = Task.Run(_channel.Dispose);
                _isClosedWhileWindowLockIsHeld = SpinWait.SpinUntil(() => !_channel.IsOpen, IsOpenTimeout);
            }
            finally
            {
                ExitLock(windowLock);
            }

            _isDisposeCompleted = dispose.Wait(DisposeTimeout);
        }

        [TestMethod]
        public void ChannelShouldBeMarkedClosedBeforeWindowAdjustWaitersAreSignaled()
        {
            Assert.IsTrue(_isClosedWhileWindowLockIsHeld);
        }

        [TestMethod]
        public void DisposeShouldComplete()
        {
            Assert.IsTrue(_isDisposeCompleted);
        }

        private static void EnterLock(object windowLock)
        {
#if NET9_0_OR_GREATER
            ((Lock)windowLock).Enter();
#else
            Monitor.Enter(windowLock);
#endif
        }

        private static void ExitLock(object windowLock)
        {
#if NET9_0_OR_GREATER
            ((Lock)windowLock).Exit();
#else
            Monitor.Exit(windowLock);
#endif
        }
    }
}
