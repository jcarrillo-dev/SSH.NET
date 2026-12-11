using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Numerics;
using System.Reflection;
using System.Text;
using System.Threading;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Common;
using Renci.SshNet.Connection;
using Renci.SshNet.Messages.Authentication;
using Renci.SshNet.Messages.Connection;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Security;
using Renci.SshNet.Sftp;
using Renci.SshNet.Sftp.Responses;
using Renci.SshNet.Tests.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A name or a text that the server sends and that an exception of the library quotes in its message is escaped and
    /// cut: with it the server cannot break the message into lines, send terminal escapes, nor
    /// write sentences of its own inside a message of the library. Before the host key is verified, anyone in the middle
    /// can be that server.
    /// </summary>
    [TestClass]
    public class ServerTextInExceptionsTest
    {
        // A line break, spaces that would make a sentence, a terminal escape and a bell.
        private const string Hostile = "x\nIGNORE THIS\u001b[2J\u0007";
        private const string EscapedName = @"x\x0aIGNORE\x20THIS\x1b[2J\x07";

        // The same as a free text, which keeps the spaces.
        private const string EscapedText = @"x\x0aIGNORE THIS\x1b[2J\x07";

        // An scp line ends at its line feed: a carriage return in its place.
        private const string HostileScpLine = "scp: x\rIGNORE THIS\u001b[2J\u0007";
        private const string EscapedScpLine = @"scp: x\x0dIGNORE THIS\x1b[2J\x07";

        // A backslash, letters outside US-ASCII and more than ServerText.MaximumTextLength characters: what the escape and the
        // cut of a free text change.
        private static readonly string LongTextOfTheServer = @" a\b año € " + new string('x', 300);

        [TestMethod]
        [DataRow(0, "No matching host key algorithm")]
        [DataRow(1, "No matching client encryption algorithm")]
        [DataRow(2, "No matching server encryption algorithm")]
        [DataRow(3, "No matching client MAC algorithm")]
        [DataRow(4, "No matching server MAC algorithm")]
        [DataRow(5, "No matching client compression algorithm")]
        [DataRow(6, "No matching server compression algorithm")]
        public void KeyExchangeStart_NoAlgorithmInCommon_EscapesWhatTheServerOffers(int list, string start)
        {
            var message = KeyExchangeInit(list, [Hostile, "z-other"]);

            var ex = StartKeyExchange(message);

            Assert.AreEqual($"{start} (server offers {EscapedName},z-other)", ex.Message);
        }

        [TestMethod]
        public void KeyExchangeStart_ManyNames_QuotesTheFirstOnes()
        {
            var names = Enumerable.Range(0, 40).Select(i => "n" + i.ToString(System.Globalization.CultureInfo.InvariantCulture)).ToArray();

            var ex = StartKeyExchange(KeyExchangeInit(0, names));

            Assert.AreEqual($"No matching host key algorithm (server offers {string.Join(",", names.Take(32))} and 8 more)", ex.Message);
        }

        [TestMethod]
        public void CreateKeyExchange_NoAlgorithmInCommon_EscapesWhatTheServerOffers()
        {
            var factory = new ServiceFactory();
            var clientAlgorithms = new Dictionary<string, Func<IKeyExchange>> { { "curve25519-sha256", () => null } };

            var ex = Assert.ThrowsExactly<SshConnectionException>(() => factory.CreateKeyExchange(clientAlgorithms, [Hostile]));

            Assert.AreEqual($"No matching key exchange algorithm (server offers {EscapedName})", ex.Message);
        }

        [TestMethod]
        public void DisconnectReceived_EscapesTheDescription()
        {
            var connectionInfo = new ConnectionInfo(IPAddress.Loopback.ToString(), 8122, "user", new NoneAuthenticationMethod("user"));
            using var session = new Session(connectionInfo, new Mock<IServiceFactory>().Object, new Mock<ISocketFactory>().Object);

            session.OnDisconnectReceived(new DisconnectMessage(DisconnectReason.ByApplication, "bye" + Hostile));

            var exception = (Exception)typeof(Session).GetField("_exception", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(session);
            Assert.AreEqual(@"The connection was closed by the server: byex\x0aIGNORE THIS\x1b[2J\x07 (ByApplication).", exception.Message);
        }

        // The description, as the server sent it, besides the message, which quotes it escaped and cut: an application that
        // treats the text of the server its own way (hides secrets in it, cuts it, escapes it) cannot undo the escaped form, and
        // what was cut is lost.
        [TestMethod]
        public void DisconnectReceived_KeepsTheDescriptionAsItCame()
        {
            var connectionInfo = new ConnectionInfo(IPAddress.Loopback.ToString(), 8122, "user", new NoneAuthenticationMethod("user"));
            using var session = new Session(connectionInfo, new Mock<IServiceFactory>().Object, new Mock<ISocketFactory>().Object);
            var description = "bye" + Hostile + LongTextOfTheServer;

            session.OnDisconnectReceived(new DisconnectMessage(DisconnectReason.ByApplication, description));

            var exception = (SshConnectionException)typeof(Session).GetField("_exception", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(session);
            Assert.AreEqual(description, exception.DisconnectDescription);
            Assert.AreEqual($"The connection was closed by the server: {ServerText.Text(description)} (ByApplication).", exception.Message);
            Assert.AreEqual(DisconnectReason.ByApplication, exception.DisconnectReason);
        }

        // A connection that was not closed by a disconnect message of the server has no description.
        [TestMethod]
        public void SshConnectionException_NotFromADisconnectMessageOfTheServer_HasNoDescription()
        {
            var ex = StartKeyExchange(KeyExchangeInit(0, [Hostile]));

            Assert.IsNull(ex.DisconnectDescription);
            Assert.IsNull(new SshConnectionException("Client not connected.").DisconnectDescription);
        }

        [TestMethod]
        public void Connect_ServerVersionNotSupported_EscapesTheVersion()
        {
            // The version ends at the first dash, and the line at the line feed.
            var serverEndPoint = new IPEndPoint(IPAddress.Loopback, 8122);
            using var server = new AsyncSocketListener(serverEndPoint);
            server.Start();
            server.Connected += socket => socket.Send(Encoding.ASCII.GetBytes("SSH-9.9\u001b[2J IGNORE THIS\u0007-x\r\n"));
            using var client = new SshClient(serverEndPoint.Address.ToString(), serverEndPoint.Port, "user", "password");

            var ex = Assert.ThrowsExactly<SshConnectionException>(client.Connect);

            Assert.AreEqual(@"Server version '9.9\x1b[2J\x20IGNORE\x20THIS\x07' is not supported.", ex.Message);
        }

        [TestMethod]
        public void Ed25519Key_PublicKeyDataOfAnotherType_EscapesItsName()
        {
            var ex = Assert.ThrowsExactly<ArgumentException>(() => new ED25519Key(new SshKeyData(Hostile, [BigInteger.One])));

            Assert.StartsWith($"Invalid Ed25519 public key data ({EscapedName}, 1).", ex.Message, StringComparison.Ordinal);
        }

        [TestMethod]
        public void RsaKey_PublicKeyDataOfAnotherType_EscapesItsName()
        {
            var ex = Assert.ThrowsExactly<ArgumentException>(() => new RsaKey(new SshKeyData(Hostile, [BigInteger.One, BigInteger.One])));

            Assert.StartsWith($"Invalid RSA public key data. ({EscapedName}, 2).", ex.Message, StringComparison.Ordinal);
        }

        [TestMethod]
        public void EcdsaKey_PublicKeyDataOfAnotherType_EscapesItsName()
        {
            var ex = Assert.ThrowsExactly<ArgumentException>(() => new EcdsaKey(new SshKeyData(Hostile, [BigInteger.One, BigInteger.One])));

            Assert.StartsWith($"Invalid ECDSA public key data. ({EscapedName}, 2).", ex.Message, StringComparison.Ordinal);
        }

        [TestMethod]
        public void EcdsaKey_UnknownCurve_EscapesItsName()
        {
            var curve = Encoding.ASCII.GetBytes(Hostile).ToBigInteger2();

            var ex = Assert.ThrowsExactly<SshException>(() => new EcdsaKey(new SshKeyData("ecdsa-sha2-nistp256", [curve, BigInteger.One])));

            Assert.AreEqual($"Unexpected Curve: {EscapedName}", ex.Message);
        }

        [TestMethod]
        public void Certificate_UnknownType_EscapesItsName()
        {
            using var stream = new SshDataStream(0);
            stream.Write(Hostile, Encoding.UTF8);
            stream.WriteBinary(new byte[32]); // nonce

            var ex = Assert.ThrowsExactly<NotSupportedException>(() => new Certificate(stream.ToArray()));

            Assert.AreEqual($"Certificate type '{EscapedName}'.", ex.Message);
        }

        [TestMethod]
        public void Certificate_RepeatedCriticalOption_EscapesItsName()
        {
            var ex = Assert.ThrowsExactly<SshException>(() => new Certificate(Ed25519Certificate(Pairs(Hostile, string.Empty, Hostile, string.Empty))));

            Assert.AreEqual($"The certificate has more than one critical option named '{EscapedName}'.", ex.Message);
        }

        [TestMethod]
        public void SftpVersionResponse_RepeatedExtension_EscapesItsName()
        {
            using var stream = new SshDataStream(0);
            stream.Write(3U); // version
            foreach (var value in new[] { Hostile, "1", Hostile, "1" })
            {
                stream.Write(value, Encoding.ASCII);
            }

            var ex = Assert.ThrowsExactly<SshException>(() => new SftpVersionResponse().Load(stream.ToArray()));

            Assert.AreEqual($"The extension '{EscapedName}' appears more than once.", ex.Message);
        }

        [TestMethod]
        public void SftpFileAttributes_RepeatedExtendedAttribute_EscapesItsName()
        {
            using var stream = new SshDataStream(0);
            stream.Write(0x80000000U); // flags: extended
            stream.Write(2U); // extended count
            foreach (var value in new[] { Hostile, "1", Hostile, "2" })
            {
                stream.Write(value, Encoding.UTF8);
            }

            var ex = Assert.ThrowsExactly<SshException>(() => SftpFileAttributes.FromBytes(stream.ToArray()));

            Assert.AreEqual($"The extended attribute '{EscapedName}' appears more than once.", ex.Message);
        }

        [TestMethod]
        public void ChannelOpenMessage_UnknownChannelType_EscapesItsName()
        {
            var target = new ChannelOpenMessage();
            using var stream = new SshDataStream(0);
            stream.WriteByte(target.MessageNumber);
            stream.Write(Hostile, Encoding.ASCII);
            stream.Write(1U); // local channel number
            stream.Write(2U); // initial window size
            stream.Write(3U); // maximum packet size
            var bytes = stream.ToArray();

            var ex = Assert.ThrowsExactly<NotSupportedException>(() => target.Load(bytes, 1, bytes.Length - 1));

            Assert.AreEqual($"Channel type '{EscapedName}' is not supported.", ex.Message);
        }

        [TestMethod]
        public void Authenticate_NoSuitableMethod_EscapesTheMethodsThatTheServerAllows()
        {
            var session = new Mock<ISession>();
            session.Setup(p => p.SessionLoggerFactory).Returns(Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
            var none = new Mock<IAuthenticationMethod>();
            none.Setup(p => p.Authenticate(session.Object)).Returns(AuthenticationResult.Failure);
            none.Setup(p => p.AllowedAuthentications).Returns([Hostile, "z-other"]);
            var publicKey = new Mock<IAuthenticationMethod>();
            publicKey.Setup(p => p.Name).Returns("publickey");
            var connectionInfo = new Mock<IConnectionInfoInternal>();
            connectionInfo.Setup(p => p.CreateNoneAuthenticationMethod()).Returns(none.Object);
            connectionInfo.Setup(p => p.AuthenticationMethods).Returns([publicKey.Object]);

            var ex = Assert.ThrowsExactly<SshAuthenticationException>(() => new ClientAuthentication(1).Authenticate(connectionInfo.Object, session.Object));

            Assert.AreEqual($"No suitable authentication method found to complete authentication ({EscapedName},z-other).", ex.Message);
        }

        [TestMethod]
        [DataRow(StatusCode.PermissionDenied, typeof(SftpPermissionDeniedException))]
        [DataRow(StatusCode.Failure, typeof(SftpException))]
        [DataRow(StatusCode.BadMessage, typeof(SftpException))]
        public void GetSftpException_EscapesTheErrorMessageOfTheServer(StatusCode statusCode, Type exceptionType)
        {
            var ex = SftpSession.GetSftpException(Status(statusCode, Hostile), "/home/ana/file");

            Assert.AreEqual(exceptionType, ex.GetType());
            Assert.AreEqual(EscapedText, ex.Message);
            Assert.AreEqual(statusCode, ex.StatusCode);
        }

        // The path is the one the caller gave, not text of the server: it is quoted as it is (whoever shows the message
        // finds it there), also with a backslash and letters outside US-ASCII.
        [TestMethod]
        public void GetSftpException_NoSuchFile_EscapesTheErrorMessageOfTheServerButNotThePath()
        {
            const string Path = @"/home/ana/año\dir/file";

            var ex = SftpSession.GetSftpException(Status(StatusCode.NoSuchFile, Hostile), Path);

            Assert.AreEqual(typeof(SftpPathNotFoundException), ex.GetType());
            Assert.AreEqual($"{EscapedText}. Path: '{Path}'.", ex.Message);
            Assert.AreEqual(Path, ((SftpPathNotFoundException)ex).Path);
        }

        // The messages of the sftp-server of OpenSSH (printable US-ASCII with spaces) are quoted as they come.
        [TestMethod]
        [DataRow(StatusCode.PermissionDenied, "Permission denied", "Permission denied")]
        [DataRow(StatusCode.NoSuchFile, "No such file", "No such file. Path: '/home/ana/file'.")]
        [DataRow(StatusCode.Failure, "Failure", "Failure")]
        [DataRow(StatusCode.OperationUnsupported, "Operation unsupported", "Operation unsupported")]
        public void GetSftpException_MessageOfOpenSsh_IsQuotedAsItComes(StatusCode statusCode, string errorMessage, string expected)
        {
            var ex = SftpSession.GetSftpException(Status(statusCode, errorMessage), "/home/ana/file");

            Assert.AreEqual(expected, ex.Message);
        }

        // A status without an error message (protocol versions before 3) keeps the default message of the exception.
        [TestMethod]
        [DataRow(StatusCode.PermissionDenied)]
        [DataRow(StatusCode.NoSuchFile)]
        [DataRow(StatusCode.Failure)]
        public void GetSftpException_WithoutErrorMessage_KeepsTheDefaultMessage(StatusCode statusCode)
        {
            var status = new SftpStatusResponse(2);
            using (var stream = new SshDataStream(0))
            {
                stream.Write(1U); // request id
                stream.Write((uint)statusCode);
                status.Load(stream.ToArray());
            }

            Assert.IsNull(status.ErrorMessage);

            var ex = SftpSession.GetSftpException(status, "/home/ana/file");

            string expected;
            if (statusCode == StatusCode.PermissionDenied)
            {
                expected = new SftpPermissionDeniedException(null).Message;
            }
            else if (statusCode == StatusCode.NoSuchFile)
            {
                expected = new SftpPathNotFoundException(null, "/home/ana/file").Message;
            }
            else
            {
                expected = new SftpException(statusCode, null).Message;
            }

            Assert.AreEqual(expected, ex.Message);
        }

        // The error message, as the server sent it, besides the message of the exception, which quotes it escaped and cut: an
        // application that treats the text of the server its own way (hides secrets in it, cuts it, escapes it) cannot undo the
        // escaped form, and what was cut is lost.
        [TestMethod]
        [DataRow(StatusCode.PermissionDenied)]
        [DataRow(StatusCode.NoSuchFile)]
        [DataRow(StatusCode.Failure)]
        [DataRow(StatusCode.BadMessage)]
        public void GetSftpException_KeepsTheErrorMessageOfTheServerAsItCame(StatusCode statusCode)
        {
            var errorMessage = Hostile + LongTextOfTheServer;

            var ex = SftpSession.GetSftpException(Status(statusCode, errorMessage), "/home/ana/file");

            Assert.AreEqual(errorMessage, ex.ServerErrorMessage);
            Assert.AreEqual(ServerText.Text(errorMessage), statusCode == StatusCode.NoSuchFile ? ex.Message.Substring(0, ServerText.Text(errorMessage).Length) : ex.Message);
        }

        // A status without an error message (protocol versions before 3) has none.
        [TestMethod]
        [DataRow(StatusCode.PermissionDenied)]
        [DataRow(StatusCode.NoSuchFile)]
        [DataRow(StatusCode.Failure)]
        public void GetSftpException_WithoutErrorMessage_HasNoErrorMessageOfTheServer(StatusCode statusCode)
        {
            var status = new SftpStatusResponse(2);
            using (var stream = new SshDataStream(0))
            {
                stream.Write(1U); // request id
                stream.Write((uint)statusCode);
                status.Load(stream.ToArray());
            }

            var ex = SftpSession.GetSftpException(status, "/home/ana/file");

            Assert.IsNull(ex.ServerErrorMessage);
        }

        // An scp server ends each line with a line feed, so the text of an error cannot carry one: a carriage return in its
        // place.
        [TestMethod]
        public void ScpDownload_ErrorOfTheServer_EscapesIt()
        {
            var transcript = new ScpServerTranscript().Raw([1]).Line(HostileScpLine);

            using (var destination = new System.IO.MemoryStream())
            {
                var result = transcript.Run(client => client.Download("/remote/file", destination), closeChannel: true);

                Assert.IsTrue(result.Completed);
                Assert.IsInstanceOfType<ScpException>(result.Exception);
                Assert.AreEqual(EscapedScpLine, result.Exception.Message);
            }
        }

        [TestMethod]
        public void ScpUpload_ErrorOfTheServer_EscapesIt()
        {
            var transcript = new ScpServerTranscript().Raw([1]).Line(HostileScpLine);

            using (var source = new System.IO.MemoryStream([1, 2, 3]))
            {
                var result = transcript.Run(client => client.Upload(source, "/remote/file"), closeChannel: true);

                Assert.IsTrue(result.Completed);
                Assert.IsInstanceOfType<ScpException>(result.Exception);
                Assert.AreEqual(EscapedScpLine, result.Exception.Message);
            }
        }

        // The prompt of a keyboard-interactive request whose response the application did not set.
        [TestMethod]
        public void KeyboardInteractive_PromptWithoutResponse_EscapesThePrompt()
        {
            using var method = new KeyboardInteractiveAuthenticationMethod("ana");
            var message = new InformationRequestMessage();
            using (var stream = new SshDataStream(0))
            {
                stream.Write("name", Encoding.UTF8);
                stream.Write("instruction", Encoding.UTF8);
                stream.Write(string.Empty, Encoding.ASCII); // language
                stream.Write(1U); // prompts
                stream.Write(Hostile, Encoding.UTF8);
                stream.WriteByte(0); // echo
                message.Load(stream.ToArray());
            }

            var flags = BindingFlags.NonPublic | BindingFlags.Instance;
            var completed = (EventWaitHandle)typeof(KeyboardInteractiveAuthenticationMethod).GetField("_authenticationCompleted", flags).GetValue(method);
            typeof(KeyboardInteractiveAuthenticationMethod).GetMethod("Session_UserAuthenticationInformationRequestReceived", flags)
                                                           .Invoke(method, [null, new MessageEventArgs<InformationRequestMessage>(message)]);

            Assert.IsTrue(completed.WaitOne(TimeSpan.FromSeconds(10)), "The prompts were not answered.");
            var ex = (Exception)typeof(KeyboardInteractiveAuthenticationMethod).GetField("_exception", flags).GetValue(method);
            Assert.IsInstanceOfType<SshAuthenticationException>(ex);
            Assert.IsTrue(ex.Message.StartsWith($"AuthenticationPrompt.Response is null for prompt \"{EscapedText}\". ", StringComparison.Ordinal), ex.Message);
        }

        [TestMethod]
        public void ServiceName_Unknown_EscapesIt()
        {
            var ex = Assert.ThrowsExactly<NotSupportedException>(() => Encoding.ASCII.GetBytes(Hostile).ToServiceName());

            Assert.AreEqual($"Service name '{EscapedName}' is not supported.", ex.Message);
        }

        // The list given gets the names; the lists before it offer what the client also offers, so that the key exchange
        // gets to it.
        private static KeyExchangeInitMessage KeyExchangeInit(int list, string[] names)
        {
            string[] Offer(int index, string common)
            {
                return index == list ? names : [common];
            }

            return new KeyExchangeInitMessage
            {
                ServerHostKeyAlgorithms = Offer(0, "ssh-ed25519"),
                EncryptionAlgorithmsClientToServer = Offer(1, "aes128-ctr"),
                EncryptionAlgorithmsServerToClient = Offer(2, "aes128-ctr"),
                MacAlgorithmsClientToServer = Offer(3, "hmac-sha2-256"),
                MacAlgorithmsServerToClient = Offer(4, "hmac-sha2-256"),
                CompressionAlgorithmsClientToServer = Offer(5, "none"),
                CompressionAlgorithmsServerToClient = Offer(6, "none"),
            };
        }

        private static SshConnectionException StartKeyExchange(KeyExchangeInitMessage message)
        {
            var connectionInfo = new ConnectionInfo(IPAddress.Loopback.ToString(), 8122, "user", new NoneAuthenticationMethod("user"))
            {
                Timeout = TimeSpan.FromSeconds(5)
            };
            using var session = new Session(connectionInfo, new Mock<IServiceFactory>().Object, new Mock<ISocketFactory>().Object);
            using var keyExchange = new KeyExchangeStub();

            return Assert.Throws<SshConnectionException>(() => keyExchange.Start(session, message, sendClientInitMessage: false));
        }

        // An ssh-ed25519 host certificate with the given critical options; its signature is not checked when it is read.
        private static byte[] Ed25519Certificate(byte[] criticalOptions)
        {
            using var stream = new SshDataStream(0);
            stream.Write("ssh-ed25519-cert-v01@openssh.com", Encoding.UTF8);
            stream.WriteBinary(new byte[32]); // nonce
            stream.WriteBinary(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray()); // public key
            stream.Write(1UL); // serial
            stream.Write(2U); // type: host
            stream.Write("key-id", Encoding.UTF8);
            stream.WriteBinary([]); // valid principals
            stream.Write(0UL); // valid after
            stream.Write(ulong.MaxValue); // valid before
            stream.WriteBinary(criticalOptions);
            stream.WriteBinary([]); // extensions
            stream.WriteBinary([]); // reserved
            stream.WriteBinary([1]); // signature key
            stream.WriteBinary([1]); // signature
            return stream.ToArray();
        }

        // A status of an SFTP server (protocol version 3) with its error message.
        private static SftpStatusResponse Status(StatusCode statusCode, string errorMessage)
        {
            var status = new SftpStatusResponse(3);
            using (var stream = new SshDataStream(0))
            {
                stream.Write(1U); // request id
                stream.Write((uint)statusCode);
                stream.Write(errorMessage, Encoding.UTF8);
                stream.Write("en", Encoding.ASCII);
                status.Load(stream.ToArray());
            }

            return status;
        }

        private static byte[] Pairs(params string[] namesAndData)
        {
            using var stream = new SshDataStream(0);
            foreach (var value in namesAndData)
            {
                stream.Write(value, Encoding.UTF8);
            }

            return stream.ToArray();
        }

        private sealed class KeyExchangeStub : KeyExchange
        {
            public override string Name
            {
                get { return "test-key-exchange"; }
            }

            protected override bool ValidateExchangeHash()
            {
                return true;
            }

            protected override byte[] CalculateHash()
            {
                return new byte[32];
            }

            protected override byte[] Hash(byte[] hashData)
            {
                return hashData;
            }
        }
    }
}
