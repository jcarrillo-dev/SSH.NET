using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Messages.Connection;

namespace Renci.SshNet.Tests.Classes.Messages.Connection
{
    /// <summary>
    /// The signal name of an "exit-signal" request is a name of the protocol that the server sends (RFC 4254, section 6.10:
    /// "TERM", "KILL"... without the "SIG" prefix), and <see cref="SshCommand.ExitSignal"/> gives it to the application as it
    /// came, like upstream: the application that puts it in a message masks, cuts and escapes it there (escaped here first, a
    /// secret that the server repeats in it would no longer match what the application masks). It is decoded as UTF-8, and a
    /// byte that is not part of valid UTF-8 comes as the character with its value (U+0080 to U+00FF): no byte is lost or
    /// replaced, and a text in valid UTF-8 inside it (a secret that the server repeats, with characters that are not ASCII)
    /// comes as it was sent, also next to such a byte.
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
        public void SignalName_WithControlsAndSpaces_IsKeptAsItCame()
        {
            var info = Load("x\nIGNORE THIS\u001b[2J\u0007");

            Assert.AreEqual("x\nIGNORE THIS\u001b[2J\u0007", info.SignalName);
        }

        [TestMethod]
        public void SignalName_LongerThanAName_IsKeptWhole()
        {
            var longName = new string('y', 200);

            var info = Load(longName);

            Assert.AreEqual(longName, info.SignalName);
        }

        [TestMethod]
        public void SignalName_InUtf8WithCharactersThatAreNotAscii_IsKept()
        {
            var name = "Se\u00f1al Pw\u00f1Lm8 \u20ac \U0001F600";

            var info = Load(Encoding.UTF8.GetBytes(name));

            Assert.AreEqual(name, info.SignalName);
        }

        [TestMethod]
        public void SignalName_WithBytesThatAreNotUtf8_KeepsEachByteAndTheUtf8AroundThem()
        {
            byte[] name = [.. Encoding.UTF8.GetBytes("pre Pw\u00f1Lm8 "), 0xFF, .. Encoding.UTF8.GetBytes(" \u20ac "), 0xE2, 0x82, 0x41, 0xC3];

            var info = Load(name);

            Assert.AreEqual("pre Pw\u00f1Lm8 \u00ff \u20ac \u00e2\u0082A\u00c3", info.SignalName);
        }

        /// <summary>
        /// The limits of well-formed UTF-8 (RFC 3629, section 4): what is not (an overlong form, a surrogate, a code point past
        /// U+10FFFF, a lead byte that never starts one) is not decoded, so that none of its bytes is replaced; what is, at the
        /// edge of those limits, is decoded.
        /// </summary>
        [TestMethod]
        public void SignalName_AtTheLimitsOfUtf8_DecodesOnlyWellFormedSequences()
        {
            byte[] name =
            [
                0xC0, 0xAF, 0x20, 0xC2, 0x80, 0x20,
                0xE0, 0x80, 0x80, 0x20, 0xE0, 0xA0, 0x80, 0x20,
                0xED, 0xA0, 0x80, 0x20, 0xED, 0x9F, 0xBF, 0x20,
                0xF0, 0x80, 0x80, 0x80, 0x20, 0xF0, 0x90, 0x80, 0x80, 0x20,
                0xF4, 0x90, 0x80, 0x80, 0x20, 0xF4, 0x8F, 0xBF, 0xBF, 0x20, 0xF5, 0x80, 0x80, 0x80, 0x20, 0xE2, 0x82, 0xC3, 0xA9,
            ];

            var info = Load(name);

            Assert.AreEqual(
                "\u00c0\u00af \u0080 \u00e0\u0080\u0080 \u0800 \u00ed\u00a0\u0080 \ud7ff \u00f0\u0080\u0080\u0080 \U00010000 \u00f4\u0090\u0080\u0080 \U0010FFFF \u00f5\u0080\u0080\u0080 \u00e2\u0082\u00e9",
                info.SignalName);
        }

        private static ExitSignalRequestInfo Load(string signalName)
        {
            return Load(Encoding.UTF8.GetBytes(signalName));
        }

        // An exit-signal request as the server sends it (RFC 4254, section 6.10), after the request name: want reply (false),
        // the signal name (its bytes), core dumped, the error message and the language tag.
        private static ExitSignalRequestInfo Load(byte[] signalName)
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
