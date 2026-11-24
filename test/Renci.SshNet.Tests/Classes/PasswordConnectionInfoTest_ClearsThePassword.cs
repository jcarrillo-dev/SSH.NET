using System;
using System.Text;

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// <see cref="PasswordConnectionInfo"/> owns its <see cref="PasswordAuthenticationMethod"/>: disposing it clears the
    /// password that the method keeps, given as a string or as bytes.
    /// </summary>
    [TestClass]
    public class PasswordConnectionInfoTest_ClearsThePassword
    {
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void Dispose_ClearsThePasswordThatItsMethodKeeps(bool isGivenAsBytes)
        {
            var info = isGivenAsBytes
                ? new PasswordConnectionInfo("host", 22, "user", Encoding.UTF8.GetBytes("s3cr3t-pässwörd"))
                : new PasswordConnectionInfo("host", 22, "user", "s3cr3t-pässwörd");
            var password = ((PasswordAuthenticationMethod)info.AuthenticationMethods[0]).Password;

            CollectionAssert.AreEqual(Encoding.UTF8.GetBytes("s3cr3t-pässwörd"), password);

            info.Dispose();

            Assert.AreEqual(-1, password.AsSpan().IndexOfAnyExcept((byte)0), "Disposing the connection info did not clear the password.");
        }
    }
}
