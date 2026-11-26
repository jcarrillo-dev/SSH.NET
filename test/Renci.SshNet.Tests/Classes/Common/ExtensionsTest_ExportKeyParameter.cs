using System.Collections.Generic;
using System.Linq;
using System.Numerics;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes.Common
{
    /// <summary>
    /// <see cref="Extensions.ExportKeyParameter(BigInteger, int)"/> exports a private parameter of an RSA key. On .NET it
    /// writes it straight into a pinned array of the length, which its owner clears; elsewhere, when it has to pad it to
    /// the length, the shorter copy that it had made is cleared.
    /// </summary>
    [TestClass]
    public class ExtensionsTest_ExportKeyParameter
    {
#if NET
        [TestMethod]
        [DataRow(8)]
        [DataRow(5)]
        public void ExportKeyParameter_WritesTheParameterIntoAPinnedArrayOfTheLength(int length)
        {
            var witness = Renci.SshNet.Tests.Common.PinnedArrayAssert.CreateWitness();
            var cleared = new List<byte[]>();
            SensitiveArrays.ClearingForTesting = (name, array) => cleared.Add(array.ToArray());

            try
            {
                var exported = new BigInteger(0x0102030405L).ExportKeyParameter(length);

                CollectionAssert.AreEqual(new byte[] { 0, 0, 0, 1, 2, 3, 4, 5 }.Skip(8 - length).ToArray(), exported);
                Renci.SshNet.Tests.Common.PinnedArrayAssert.IsPinned(exported, witness, "The exported parameter is not pinned.");
                Assert.IsEmpty(cleared, "Another array held the parameter: a pinned one is written to measure.");
            }
            finally
            {
                SensitiveArrays.ClearingForTesting = null;
            }
        }
#else
        [TestMethod]
        public void ExportKeyParameter_ShorterThanTheLength_PadsItAndClearsTheShorterCopy()
        {
            var cleared = new List<(string Name, byte[] Array, byte[] Content)>();
            SensitiveArrays.ClearingForTesting = (name, array) => cleared.Add((name, array, array.ToArray()));

            try
            {
                var exported = new BigInteger(0x0102030405L).ExportKeyParameter(8);

                CollectionAssert.AreEqual(new byte[] { 0, 0, 0, 1, 2, 3, 4, 5 }, exported);
                Assert.IsTrue(
                    cleared.Exists(c => c.Name == "rsa parameters" && c.Content.SequenceEqual(new byte[] { 1, 2, 3, 4, 5 })),
                    "The shorter copy of the parameter was not cleared.");
                Assert.IsTrue(cleared.TrueForAll(c => c.Array.All(b => b == 0)), "The shorter copy of the parameter is not zero.");
            }
            finally
            {
                SensitiveArrays.ClearingForTesting = null;
            }
        }
#endif
    }
}
