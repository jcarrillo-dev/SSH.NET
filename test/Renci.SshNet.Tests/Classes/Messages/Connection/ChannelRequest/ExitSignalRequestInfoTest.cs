using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Messages.Connection
{
    /// <summary>
    /// The signal name of an "exit-signal" request is a name of the protocol that the server sends (RFC 4254, section 6.10:
    /// "TERM", "KILL"... without the "SIG" prefix), and <see cref="SshCommand.ExitSignal"/> gives it to the application,
    /// which can put it in a message: like the other names of the protocol, it is escaped and cut (<see cref="ServerText.Name(string)"/>),
    /// so that a server cannot break that message into lines, send terminal escapes or write sentences of its own in it.
    /// </summary>
    [TestClass]
    public class ExitSignalRequestInfoTest
    {
        [TestMethod]
        public void SignalName_OfAServerName_IsKept()
        {
            var info = Load("TERM");

            Assert.AreEqual("TERM", info.SignalName);
        }

        [TestMethod]
        public void SignalName_WithControlsAndSpaces_IsEscaped()
        {
            var info = Load("x\nIGNORE THIS\u001b[2J\u0007");

            Assert.AreEqual(@"x\x0aIGNORE\x20THIS\x1b[2J\x07", info.SignalName);
        }

        [TestMethod]
        public void SignalName_LongerThanAName_IsCut()
        {
            var longName = new string('y', 200);

            var info = Load(longName);

            Assert.AreEqual(ServerText.Name(longName), info.SignalName);
            Assert.AreNotEqual(longName, info.SignalName);
        }

        // An exit-signal request as the server sends it (RFC 4254, section 6.10), after the request name: want reply (false),
        // the signal name, core dumped, the error message and the language tag.
        private static ExitSignalRequestInfo Load(string signalName)
        {
            using var stream = new SshDataStream(0);
            stream.WriteByte(0);
            stream.WriteBinary(System.Text.Encoding.ASCII.GetBytes(signalName));
            stream.WriteByte(0);
            stream.WriteBinary([]);
            stream.WriteBinary([]);

            var info = new ExitSignalRequestInfo();
            info.Load(stream.ToArray());
            return info;
        }
    }
}
