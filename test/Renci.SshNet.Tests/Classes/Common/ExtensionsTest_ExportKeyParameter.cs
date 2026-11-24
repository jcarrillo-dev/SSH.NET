using System.Collections.Generic;
using System.Linq;
using System.Numerics;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes.Common
{
    /// <summary>
    /// <see cref="Extensions.ExportKeyParameter(BigInteger, int)"/> exports a private parameter of an RSA key: when it has
    /// to pad it to the length, the shorter copy that it had made is cleared.
    /// </summary>
    [TestClass]
    public class ExtensionsTest_ExportKeyParameter
    {
        [TestMethod]
        public void ExportKeyParameter_ShorterThanTheLength_PadsItAndClearsTheShorterCopy()
        {
            var cleared = new List<(string Name, byte[] Content)>();
            SensitiveArrays.ClearingForTesting = (name, array) => cleared.Add((name, array.ToArray()));

            try
            {
                var exported = new BigInteger(0x0102030405L).ExportKeyParameter(8);

                CollectionAssert.AreEqual(new byte[] { 0, 0, 0, 1, 2, 3, 4, 5 }, exported);
                Assert.IsTrue(
                    cleared.Exists(c => c.Name == "rsa parameters" && c.Content.SequenceEqual(new byte[] { 1, 2, 3, 4, 5 })),
                    "The shorter copy of the parameter was not cleared.");
            }
            finally
            {
                SensitiveArrays.ClearingForTesting = null;
            }
        }
    }
}
