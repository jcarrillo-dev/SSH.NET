using System;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// The password is kept, for as long as the method may authenticate, in an array of its own that the garbage collector
    /// does not move, and <see cref="AuthenticationMethod.Dispose()"/> clears it.
    /// </summary>
    [TestClass]
    public class PasswordAuthenticationMethodTest_ClearsThePassword
    {
        private const string Password = "s3cr3t-pässwörd";

        [TestMethod]
        public void Dispose_ClearsThePassword_GivenAsAString()
        {
            var method = new PasswordAuthenticationMethod("user", Password);
            var password = method.Password;

            CollectionAssert.AreEqual(Encoding.UTF8.GetBytes(Password), password);

            method.Dispose();

            Assert.AreEqual(-1, password.AsSpan().IndexOfAnyExcept((byte)0), "Dispose did not clear the password.");
        }

        [TestMethod]
        public void Dispose_ClearsThePassword_GivenAsBytes_AndNotTheBytesOfTheCaller()
        {
            var given = Encoding.UTF8.GetBytes(Password);
            var method = new PasswordAuthenticationMethod("user", given);
            var password = method.Password;

            Assert.AreNotSame(given, password, "The method keeps the array of the caller, which it does not own.");
            CollectionAssert.AreEqual(given, password);

            method.Dispose();

            Assert.AreEqual(-1, password.AsSpan().IndexOfAnyExcept((byte)0), "Dispose did not clear the password.");
            CollectionAssert.AreEqual(Encoding.UTF8.GetBytes(Password), given, "Dispose cleared the array of the caller.");
        }

#if NET
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void ThePassword_IsPinned(bool isGivenAsBytes)
        {
            var witness = Renci.SshNet.Tests.Common.PinnedArrayAssert.CreateWitness();

            using (var method = isGivenAsBytes ? new PasswordAuthenticationMethod("user", Encoding.UTF8.GetBytes(Password)) : new PasswordAuthenticationMethod("user", Password))
            {
                Renci.SshNet.Tests.Common.PinnedArrayAssert.IsPinned(method.Password, witness, "The password is not pinned.");
            }
        }
#endif
    }
}
