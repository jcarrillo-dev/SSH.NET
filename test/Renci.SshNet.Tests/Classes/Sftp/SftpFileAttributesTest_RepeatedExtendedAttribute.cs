using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Sftp;

namespace Renci.SshNet.Tests.Classes.Sftp
{
    /// <summary>
    /// Attributes from the server that repeat the name of an extended attribute fail with an error that says so, not with
    /// the <see cref="System.ArgumentException"/> of a dictionary ("An item with the same key has already been added").
    /// </summary>
    [TestClass]
    public class SftpFileAttributesTest_RepeatedExtendedAttribute
    {
        [TestMethod]
        public void FromBytes_DistinctExtendedAttributes_LoadsThem()
        {
            var attributes = SftpFileAttributes.FromBytes([
                0x80, 0, 0, 0, // flags: extended
                0, 0, 0, 2, // extended count
                0, 0, 0, 1, (byte)'a', 0, 0, 0, 1, (byte)'1',
                0, 0, 0, 1, (byte)'b', 0, 0, 0, 1, (byte)'2',
            ]);

            Assert.HasCount(2, attributes.Extensions);
        }

        [TestMethod]
        public void FromBytes_RepeatedExtendedAttribute_ThrowsSshException()
        {
            var ex = Assert.ThrowsExactly<SshException>(() => SftpFileAttributes.FromBytes([
                0x80, 0, 0, 0, // flags: extended
                0, 0, 0, 2, // extended count
                0, 0, 0, 1, (byte)'a', 0, 0, 0, 1, (byte)'1',
                0, 0, 0, 1, (byte)'a', 0, 0, 0, 1, (byte)'2',
            ]));

            Assert.AreEqual("The extended attribute 'a' appears more than once.", ex.Message);
        }
    }
}
