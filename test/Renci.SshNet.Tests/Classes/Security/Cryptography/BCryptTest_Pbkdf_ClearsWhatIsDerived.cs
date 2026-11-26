using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;
using Renci.SshNet.Security.Cryptography;

namespace Renci.SshNet.Tests.Classes.Security.Cryptography
{
    /// <summary>
    /// What <see cref="BCrypt.Pbkdf(byte[], byte[], int, byte[])"/> derives from the passphrase on its way to the key
    /// (the hash of the passphrase, the output of each round and the state of the cipher) is cleared when it returns:
    /// with it the key of a private key file can be computed without the passphrase.
    /// </summary>
    [TestClass]
    public class BCryptTest_Pbkdf_ClearsWhatIsDerived
    {
        private readonly List<(string Name, byte[] Array, byte[] Content)> _cleared = [];

        [TestInitialize]
        public void Watch()
        {
            SensitiveArrays.ClearingForTesting = (name, array) => _cleared.Add((name, array, array.ToArray()));
        }

        [TestCleanup]
        public void StopWatching()
        {
            SensitiveArrays.ClearingForTesting = null;
        }

        [TestMethod]
        public void Pbkdf_ClearsTheHashOfThePassphraseAndTheOutputOfTheRounds()
        {
            var password = Encoding.UTF8.GetBytes("a passphrase");
            var salt = Encoding.ASCII.GetBytes("0123456789abcdef");
            var output = new byte[48];
            byte[] hashOfThePassphrase;

#pragma warning disable CA1850 // Prefer static HashData method; there is none on .NET Framework.
            using (var sha512 = SHA512.Create())
            {
                hashOfThePassphrase = sha512.ComputeHash(password);
            }
#pragma warning restore CA1850 // Prefer static HashData method

            new BCrypt().Pbkdf(password, salt, rounds: 4, output);

            Assert.AreNotEqual(-1, output.AsSpan().IndexOfAnyExcept((byte)0), "There is no output.");
            Assert.IsTrue(
                _cleared.Exists(c => c.Name == "bcrypt" && c.Content.AsSpan().SequenceEqual(hashOfThePassphrase)),
                "The hash of the passphrase was not cleared.");
            Assert.IsGreaterThanOrEqualTo(2, _cleared.Count(c => c.Name == "bcrypt" && c.Content.Length == 32), "The output of the rounds was not cleared.");
            Assert.IsGreaterThanOrEqualTo(1, _cleared.Count(c => c.Name == "bcrypt" && c.Content.Length == 64 && !c.Content.AsSpan().SequenceEqual(hashOfThePassphrase)), "The hash of the output of the previous round was not cleared.");

            // The tests are told of an array before it is cleared: the arrays themselves are checked afterwards.
            foreach (var (_, array, _) in _cleared)
            {
                Assert.AreEqual(-1, array.AsSpan().IndexOfAnyExcept((byte)0), "An array that Pbkdf cleared is not zero.");
            }
        }

        [TestMethod]
        public void Pbkdf_ClearsTheStateOfTheCipher()
        {
            var bcrypt = new BCrypt();

            bcrypt.Pbkdf(Encoding.UTF8.GetBytes("a passphrase"), Encoding.ASCII.GetBytes("0123456789abcdef"), rounds: 2, new byte[48]);

            foreach (var field in new[] { "_P", "_S" })
            {
                var state = (uint[])typeof(BCrypt).GetField(field, BindingFlags.NonPublic | BindingFlags.Instance).GetValue(bcrypt);

                Assert.IsNotNull(state, $"There is no {field}.");
                Assert.AreEqual(-1, state.AsSpan().IndexOfAnyExcept(0u), $"The state {field} of the cipher was not cleared.");
            }
        }
    }
}
