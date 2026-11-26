using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Security;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A private key read from a stream whose length is not known goes into arrays that double as it is read: the one
    /// that holds the whole file, and every one before it, is cleared when the key has been read.
    /// </summary>
    [TestClass]
    public class PrivateKeyFileTest_StreamThatCannotSeek : TestBase
    {
        [TestMethod]
        public void Open_ClearsEveryArrayThatTheFileWasReadInto()
        {
            var file = ReadAll("Key.OPENSSH.RSA.txt");
            var cleared = new List<(string Name, byte[] Array, byte[] Content)>();
            SensitiveArrays.ClearingForTesting = (name, array) => cleared.Add((name, array, array.ToArray()));

            try
            {
                using (var stream = new StreamThatCannotSeek(file))
                using (var keyFile = new PrivateKeyFile(stream))
                {
                    Assert.IsInstanceOfType<RsaKey>(keyFile.Key);
                }
            }
            finally
            {
                SensitiveArrays.ClearingForTesting = null;
            }

            var arrays = cleared.Where(c => c.Name == "file").ToList();
            Assert.IsGreaterThanOrEqualTo(2, arrays.Count, "The file was expected to be read into an array that grew.");
            Assert.IsTrue(arrays.Exists(c => c.Content.AsSpan().StartsWith(file)), "The array with the whole file was not cleared.");

            // The tests are told of an array before it is cleared: the arrays themselves are checked afterwards.
            foreach (var (_, array, _) in arrays)
            {
                Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept((byte)0), "An array that the file was read into is not zero.");
            }
        }

        private static byte[] ReadAll(string name)
        {
            using (var stream = GetData(name))
            using (var memory = new MemoryStream())
            {
                stream.CopyTo(memory);
                return memory.ToArray();
            }
        }

#pragma warning disable IDE0022 // Use block body for method
#pragma warning disable IDE0025 // Use block body for property
#pragma warning disable IDE0027 // Use block body for accessor
        private sealed class StreamThatCannotSeek(byte[] content) : Stream
        {
            private readonly MemoryStream _content = new(content);

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override int Read(byte[] buffer, int offset, int count) => _content.Read(buffer, offset, count);

            public override void Flush()
            {
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    _content.Dispose();
                }

                base.Dispose(disposing);
            }
        }
#pragma warning restore IDE0027 // Use block body for accessor
#pragma warning restore IDE0025 // Use block body for property
#pragma warning restore IDE0022 // Use block body for method
    }
}
