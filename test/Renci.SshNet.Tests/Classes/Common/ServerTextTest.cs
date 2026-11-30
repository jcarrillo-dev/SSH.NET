using System.Linq;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes.Common
{
    /// <summary>
    /// How the text that the server sends is quoted in the message of an exception: a name keeps the printable US-ASCII
    /// of an SSH name (RFC 4251, section 6) and is cut at 64 characters; a free text also keeps its spaces and is cut at
    /// 256; everything else is escaped, the backslash too, so that an escape cannot be faked.
    /// </summary>
    [TestClass]
    public class ServerTextTest
    {
        [TestMethod]
        [DataRow("ssh-ed25519")]
        [DataRow("kex-strict-s-v00@openssh.com")]
        [DataRow("aes256-gcm@openssh.com")]
        public void Name_OfAnSshAlgorithm_IsUnchanged(string name)
        {
            Assert.AreEqual(name, ServerText.Name(name));
        }

        [TestMethod]
        public void Name_WhatIsNotPrintableUsAsciiTheSpaceAndTheBackslash_AreEscaped()
        {
            Assert.AreEqual(@"a\x0ab\x20c\\d\x1be\x7ff\x00g\xf3h\u2028i\ufeffj", ServerText.Name("a\nb c\\d\u001be\u007ff\0g\u00f3h\u2028i\ufeffj"));
        }

        [TestMethod]
        public void Name_LongerThan64Characters_IsCut()
        {
            var name = new string('a', 64) + "IGNORE";

            Assert.AreEqual(new string('a', 64) + "...", ServerText.Name(name));
        }

        [TestMethod]
        public void Name_Of64Characters_IsWhole()
        {
            var name = new string('a', 64);

            Assert.AreEqual(name, ServerText.Name(name));
        }

        [TestMethod]
        public void Name_Null_IsEmpty()
        {
            Assert.AreEqual(string.Empty, ServerText.Name(null));
        }

        [TestMethod]
        public void NameList_UpTo32Names_QuotesThemAll()
        {
            var names = Enumerable.Range(0, 32).Select(i => "n" + i).ToArray();

            Assert.AreEqual(string.Join(",", names), ServerText.NameList(names));
        }

        [TestMethod]
        public void NameList_MoreThan32Names_QuotesTheFirst32AndCountsTheRest()
        {
            var names = Enumerable.Range(0, 33).Select(i => "n" + i).ToArray();

            Assert.AreEqual(string.Join(",", names.Take(32)) + " and 1 more", ServerText.NameList(names));
        }

        [TestMethod]
        public void NameList_EscapesEachName()
        {
            Assert.AreEqual(@"a\x0ab,c\x20d", ServerText.NameList(["a\nb", "c d"]));
        }

        [TestMethod]
        public void Text_KeepsItsSpacesAndEscapesTheRest()
        {
            Assert.AreEqual(@"Too many authentication failures\x0d\x0aIGNORE\x1b[2J", ServerText.Text("Too many authentication failures\r\nIGNORE\u001b[2J"));
        }

        [TestMethod]
        public void Text_LongerThan256Characters_IsCut()
        {
            var text = new string('b', 256) + " IGNORE";

            Assert.AreEqual(new string('b', 256) + "...", ServerText.Text(text));
        }
    }
}
