using System;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The command ends with an "exit-signal" request of the server (RFC 4254, section 6.10) and no exit status:
    /// <see cref="SshCommand.ExitSignal"/> gives the signal name as the server sent it, with its controls, its spaces and its
    /// characters that are not ASCII, and with each byte that is not part of valid UTF-8 as the character with its value. The
    /// application that quotes it masks, cuts and escapes it: escaped or with its bytes replaced here, a secret that the server
    /// repeats in it would no longer match what the application masks.
    /// </summary>
    [TestClass]
    public class SshCommandTest_ExecuteAsync_ExitSignal
    {
        private Mock<ISession> _sessionMock;
        private Mock<IChannelSession> _channelSessionMock;
        private string _commandText;
        private SshCommand _sshCommand;
        private byte[] _signalName;

        [TestInitialize]
        public void Setup()
        {
            _sessionMock = new Mock<ISession>(MockBehavior.Strict);
            _ = _sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _commandText = new Random().Next().ToString(CultureInfo.InvariantCulture);
            _channelSessionMock = new Mock<IChannelSession>(MockBehavior.Strict);

            _ = _sessionMock.Setup(p => p.CreateChannelSession()).Returns(_channelSessionMock.Object);
            _ = _channelSessionMock.Setup(p => p.Open(It.IsAny<CancellationToken>()));
            _ = _channelSessionMock.Setup(p => p.SendExecRequest(_commandText))
                                   .Callback(() =>
                                       {
                                           _channelSessionMock.Raise(p => p.RequestReceived += null, new ChannelRequestEventArgs(LoadExitSignal(_signalName)));
                                           _channelSessionMock.Raise(p => p.Closed += null, new ChannelEventArgs(0));
                                       })
                                   .Returns(true);
            _ = _channelSessionMock.Setup(p => p.Dispose());

            _sshCommand = new SshCommand(_sessionMock.Object, _commandText, Encoding.UTF8);
        }

        [TestCleanup]
        public void TearDown()
        {
            _sshCommand?.Dispose();
        }

        [TestMethod]
        [Timeout(10000)]
        public async Task ExitSignal_WithControlsSpacesAndCharactersThatAreNotAscii_IsTheNameAsItCame()
        {
            const string name = "KILL\n[aviso] Pw\u00f1Lm8 \u20ac\u001b[2J\u2028x";
            _signalName = Encoding.UTF8.GetBytes(name);

            await _sshCommand.ExecuteAsync();

            Assert.AreEqual(name, _sshCommand.ExitSignal);
            Assert.IsNull(_sshCommand.ExitStatus);
        }

        [TestMethod]
        [Timeout(10000)]
        public async Task ExitSignal_WithBytesThatAreNotUtf8_KeepsEachByteAndTheUtf8AroundThem()
        {
            _signalName = [.. Encoding.UTF8.GetBytes("TERM Pw\u00f1Lm8 "), 0xFF, 0x0A, 0xC3];

            await _sshCommand.ExecuteAsync();

            Assert.AreEqual("TERM Pw\u00f1Lm8 \u00ff\n\u00c3", _sshCommand.ExitSignal);
        }

        // An exit-signal request as the server sends it, after the request name: want reply (false), the signal name (its
        // bytes), core dumped (false), the error message and the language tag.
        private static ExitSignalRequestInfo LoadExitSignal(byte[] signalName)
        {
            using var stream = new SshDataStream(0);
            stream.WriteByte(0);
            stream.WriteBinary(signalName);
            stream.WriteByte(0);
            stream.WriteBinary([]);
            stream.WriteBinary([]);

            var info = new ExitSignalRequestInfo();
            info.Load(stream.ToArray());
            return info;
        }
    }
}
