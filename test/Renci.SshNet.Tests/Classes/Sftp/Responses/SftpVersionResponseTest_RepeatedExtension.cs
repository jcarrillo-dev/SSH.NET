using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Sftp.Responses;

namespace Renci.SshNet.Tests.Classes.Sftp.Responses
{
    /// <summary>
    /// A version response of an SFTP server that repeats the name of an extension fails with an error that says so, not
    /// with the <see cref="System.ArgumentException"/> of a dictionary ("An item with the same key has already been added").
    /// </summary>
    [TestClass]
    public class SftpVersionResponseTest_RepeatedExtension
    {
        [TestMethod]
        public void Load_DistinctExtensions_LoadsThem()
        {
            var target = new SftpVersionResponse();

            target.Load(Response("posix-rename@openssh.com", "1", "statvfs@openssh.com", "2"));

            Assert.AreEqual(3U, target.Version);
            Assert.HasCount(2, target.Extensions);
        }

        [TestMethod]
        public void Load_RepeatedExtension_ThrowsSshException()
        {
            var target = new SftpVersionResponse();

            var ex = Assert.ThrowsExactly<SshException>(() => target.Load(Response("posix-rename@openssh.com", "1", "posix-rename@openssh.com", "1")));

            Assert.AreEqual("The extension 'posix-rename@openssh.com' appears more than once.", ex.Message);
        }

        private static byte[] Response(params string[] namesAndData)
        {
            using var stream = new SshDataStream(0);
            stream.Write(3U); // version
            foreach (var value in namesAndData)
            {
                stream.Write(value, Encoding.ASCII);
            }

            return stream.ToArray();
        }
    }
}
