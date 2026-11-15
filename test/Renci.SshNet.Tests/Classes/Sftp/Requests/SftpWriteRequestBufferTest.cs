using System;
using System.Reflection;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Sftp.Requests;

namespace Renci.SshNet.Tests.Classes.Sftp.Requests
{
    [TestClass]
    public class SftpWriteRequestBufferTest
    {
        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void Dispose_ClearsTheDataOfTheLastAndOfEarlierRequests(bool usePool)
        {
            var handle = new byte[] { 1, 2, 3, 4 };
            var longData = new byte[1000];
            longData.AsSpan().Fill((byte)'A');
            var shortData = new byte[100];
            shortData.AsSpan().Fill((byte)'B');

            var buffer = new SftpWriteRequestBuffer(handle, longData.Length, usePool);
            var array = (byte[])typeof(SftpWriteRequestBuffer).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(buffer)!;

            // The buffer is reused for every request of an upload: the last one may be shorter than an earlier one.
            longData.CopyTo(buffer.Data.AsSpan());
            buffer.DataLength = longData.Length;
            shortData.CopyTo(buffer.Data.AsSpan());
            buffer.DataLength = shortData.Length;

            Assert.IsTrue(array.AsSpan().IndexOf((byte)'A') >= 0);

            buffer.Dispose();

            Assert.IsTrue(array.AsSpan().IndexOfAny((byte)'A', (byte)'B') < 0, "The file data is still in the array after Dispose.");
        }

        [TestMethod]
        public void Dispose_Twice_DoesNotThrow()
        {
            var buffer = new SftpWriteRequestBuffer(new byte[] { 1 }, 0, "s3cr3t"u8, usePool: true);

            buffer.Dispose();
            buffer.Dispose();
        }
    }
}
