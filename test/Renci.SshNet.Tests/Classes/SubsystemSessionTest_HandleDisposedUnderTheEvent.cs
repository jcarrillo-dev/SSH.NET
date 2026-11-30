using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// An event of the channel or of the SSH session that arrives while another thread disposes the subsystem session: the
    /// handler may read a wait handle that the disposal then disposes. The handler does not fail for it: an exception from
    /// it would reach the thread that receives the messages of the SSH session, which takes it for an error of the whole
    /// connection. The disposal is simulated by disposing the handle, as Dispose does right after the handler read it.
    /// </summary>
    [TestClass]
    public class SubsystemSessionTest_HandleDisposedUnderTheEvent
    {
        private const string SubsystemName = "sftp";

        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelMock;
        private SubsystemSessionStub _subsystemSession;
        private List<Exception> _errors;

        [TestInitialize]
        public void Setup()
        {
            _sessionMock = new Mock<ISession>();
            _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _channelMock = new Mock<IChannelSession>();
            _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelMock.Object);
            _channelMock.Setup(p => p.SendSubsystemRequest(SubsystemName)).Returns(true);
            _channelMock.Setup(p => p.IsOpen).Returns(true);

            _subsystemSession = new SubsystemSessionStub(_sessionMock.Object, SubsystemName, Timeout.Infinite);
            _errors = new List<Exception>();
            _subsystemSession.ErrorOccurred += (sender, e) => _errors.Add(e.Exception);
            _subsystemSession.Connect();
        }

        [TestMethod]
        public void ChannelException_TheErrorHandleWasDisposed_RaisesTheErrorWithoutFailing()
        {
            DisposeHandle("_errorOccurredWaitHandle");
            var error = new SshException("The channel failed.");

            _channelMock.Raise(p => p.Exception += null, new ExceptionEventArgs(error));

            CollectionAssert.AreEqual(new[] { error }, _errors);
        }

        [TestMethod]
        public void ChannelClosed_TheHandleWasDisposed_DoesNotFail()
        {
            DisposeHandle("_channelClosedWaitHandle");

            _channelMock.Raise(p => p.Closed += null, new ChannelEventArgs(1));

            Assert.IsEmpty(_errors);
        }

        [TestMethod]
        public void SessionDisconnected_TheHandleWasDisposed_RaisesDisconnectedWithoutFailing()
        {
            DisposeHandle("_sessionDisconnectedWaitHandle");
            var disconnected = 0;
            _subsystemSession.Disconnected += (sender, e) => disconnected++;

            _sessionMock.Raise(p => p.Disconnected += null, EventArgs.Empty);

            Assert.AreEqual(1, disconnected);
        }

        private void DisposeHandle(string name)
        {
            var handle = (EventWaitHandle)typeof(SubsystemSession).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance).GetValue(_subsystemSession);
            handle.Dispose();
        }
    }
}
