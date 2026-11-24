using System;
#if NET
using System.Collections.Generic;
#endif
using System.Reflection;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

#if NET
using Renci.SshNet.Common;
#endif
using Renci.SshNet.Security.Cryptography;

namespace Renci.SshNet.Tests.Classes.Security.Cryptography
{
    /// <summary>
    /// The arrays in which <see cref="BCrypt.Pbkdf(byte[], byte[], int, byte[])"/> keeps what it derives are created once,
    /// and pinned: an array created again for each hash would leave a copy of the state of the cipher behind every time.
    /// The output of each hash is cleared with the rest.
    /// </summary>
    [TestClass]
    public class BCryptTest_Pbkdf_ArraysOfItsState
    {
        [TestMethod]
        public void Pbkdf_ClearsTheOutputOfTheLastHash()
        {
            var bcrypt = new BCrypt();

            bcrypt.Pbkdf(Encoding.UTF8.GetBytes("a passphrase"), Encoding.ASCII.GetBytes("0123456789abcdef"), rounds: 2, new byte[48]);

            var output = (uint[])typeof(BCrypt).GetField("_buf", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(bcrypt);
            Assert.AreEqual(-1, output.AsSpan().IndexOfAnyExcept(0u), "The output of the last hash was not cleared.");
        }

#if NET
        [TestMethod]
        public void Pbkdf_KeepsWhatItDerivesInArraysThatAreCreatedOnceAndPinned()
        {
            var witness = Renci.SshNet.Tests.Common.PinnedArrayAssert.CreateWitness();
            var cleared = new List<byte[]>();
            var bcrypt = new BCrypt();
            SensitiveArrays.ClearingForTesting = (name, array) => cleared.Add(array);

            try
            {
                bcrypt.Pbkdf(Encoding.UTF8.GetBytes("a passphrase"), Encoding.ASCII.GetBytes("0123456789abcdef"), rounds: 4, new byte[48]);
            }
            finally
            {
                SensitiveArrays.ClearingForTesting = null;
            }

            Assert.HasCount(4, cleared, "Each of the hash of the passphrase, the salt of the round, the output and the sum is one array.");

            foreach (var array in cleared)
            {
                Renci.SshNet.Tests.Common.PinnedArrayAssert.IsPinned(array, witness, "An array of what bcrypt derives is not pinned.");
            }

            var pinnedGeneration = GC.GetGeneration(GC.AllocateArray<byte>(16, pinned: true));

            if (GC.GetGeneration(witness) >= pinnedGeneration)
            {
                Assert.Inconclusive("The witness created before the arrays has already reached the oldest generation: an ordinary array could not be told from a pinned one.");
            }

            foreach (var field in new[] { "_P", "_S", "_buf" })
            {
                var state = typeof(BCrypt).GetField(field, BindingFlags.NonPublic | BindingFlags.Instance).GetValue(bcrypt);

                Assert.AreEqual(pinnedGeneration, GC.GetGeneration(state), $"The state {field} is not pinned.");
            }
        }
#endif
    }
}
