using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// <see cref="SftpClient.DownloadFile(string, System.IO.Stream, System.Action{ulong})"/> and the copy of a
    /// <see cref="Renci.SshNet.Sftp.SftpFileStream"/> to another stream, against the same simulated server: the file goes to the output
    /// through an array of the library that the garbage collector does not move and that is cleared when it is given back,
    /// as with <see cref="SftpClient.ReadFile(string, long, long, System.IO.Stream, System.Action{ulong})"/>. With the
    /// array of the shared pool, the file stayed in it in the clear after the copy. The arrays are larger than the
    /// threshold of the large object heap, so the tests cannot tell a pinned one from another: they check the clearing.
    /// </summary>
    public partial class SftpClientTest_ReadFile
    {
        [TestMethod]
        public void DownloadFile_TheArraysThatTheOutputGets_AreClearedWhenItReturns()
        {
            var file = FileOfLength(300000);
            Connect(file);
            using var output = new CapturingStream();

            _client.DownloadFile(Path, output);

            CollectionAssert.AreEqual(file, output.Content.ToArray());
            AssertCleared(output);
        }

        [TestMethod]
        public async Task DownloadFileAsync_TheArraysThatTheOutputGets_AreClearedWhenItReturns()
        {
            var file = FileOfLength(300000);
            Connect(file);
            using var output = new CapturingStream();

            await _client.DownloadFileAsync(Path, output);

            CollectionAssert.AreEqual(file, output.Content.ToArray());
            AssertCleared(output);
        }

        [TestMethod]
        public void CopyTo_TheArraysThatTheDestinationGets_AreClearedWhenItReturns()
        {
            var file = FileOfLength(300000);
            Connect(file);
            using var output = new CapturingStream();

            using (var stream = _client.OpenRead(Path))
            {
                stream.CopyTo(output);
            }

            CollectionAssert.AreEqual(file, output.Content.ToArray());
            AssertCleared(output);
        }

        [TestMethod]
        public async Task CopyToAsync_TheArraysThatTheDestinationGets_AreClearedWhenItReturns()
        {
            var file = FileOfLength(300000);
            Connect(file);
            using var output = new CapturingStream();

            using (var stream = _client.OpenRead(Path))
            {
                await stream.CopyToAsync(output);
            }

            CollectionAssert.AreEqual(file, output.Content.ToArray());
            AssertCleared(output);
        }
    }
}
