#nullable enable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

using Renci.SshNet.Common;
using Renci.SshNet.Security;
using Renci.SshNet.Security.Cryptography;

namespace Renci.SshNet
{
    /// <summary>
    /// Represents private key information.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The following private keys are supported:
    /// <list type="bullet">
    ///     <item>
    ///         <description>RSA in OpenSSL PEM, ssh.com, OpenSSH and PuTTY key format</description>
    ///     </item>
    ///     <item>
    ///         <description>ECDSA 256/384/521 in OpenSSL PEM, OpenSSH and PuTTY key format</description>
    ///     </item>
    ///     <item>
    ///         <description>ED25519 in OpenSSL PEM, OpenSSH and PuTTY key format</description>
    ///     </item>
    /// </list>
    /// </para>
    /// <para>
    /// The following encryption algorithms are supported for OpenSSL traditional PEM:
    /// <list type="bullet">
    ///     <item>
    ///         <description>DES-EDE3-CBC</description>
    ///     </item>
    ///     <item>
    ///         <description>DES-EDE3-CFB</description>
    ///     </item>
    ///     <item>
    ///         <description>AES-128-CBC</description>
    ///     </item>
    ///     <item>
    ///         <description>AES-192-CBC</description>
    ///     </item>
    ///     <item>
    ///         <description>AES-256-CBC</description>
    ///     </item>
    /// </list>
    /// </para>
    /// <para>
    /// Private keys in OpenSSL PKCS#8 PEM format can be encrypted using any cipher method BouncyCastle supports.
    /// </para>
    /// <para>
    /// The following encryption algorithms are supported for ssh.com format:
    /// <list type="bullet">
    ///     <item>
    ///         <description>3des-cbc</description>
    ///     </item>
    /// </list>
    /// </para>
    /// <para>
    /// The following encryption algorithms are supported for OpenSSH key format:
    /// <list type="bullet">
    ///     <item>
    ///         <description>3des-cbc</description>
    ///     </item>
    ///     <item>
    ///         <description>aes128-cbc</description>
    ///     </item>
    ///     <item>
    ///         <description>aes192-cbc</description>
    ///     </item>
    ///     <item>
    ///         <description>aes256-cbc</description>
    ///     </item>
    ///     <item>
    ///         <description>aes128-ctr</description>
    ///     </item>
    ///     <item>
    ///         <description>aes192-ctr</description>
    ///     </item>
    ///     <item>
    ///         <description>aes256-ctr</description>
    ///     </item>
    ///     <item>
    ///         <description>aes128-gcm@openssh.com</description>
    ///     </item>
    ///     <item>
    ///         <description>aes256-gcm@openssh.com</description>
    ///     </item>
    ///     <item>
    ///         <description>chacha20-poly1305@openssh.com</description>
    ///     </item>
    /// </list>
    /// </para>
    /// <para>
    /// The following encryption algorithms are supported for PuTTY key format:
    /// <list type="bullet">
    ///     <item>
    ///         <description>aes256-cbc</description>
    ///     </item>
    /// </list>
    /// </para>
    /// </remarks>
    public partial class PrivateKeyFile : IPrivateKeySource, IDisposable
    {
        private const string PrivateKeyPattern = @"^-+ *BEGIN (?<keyName>\w+( \w+)*) *-+\r?\n((Proc-Type: 4,ENCRYPTED\r?\nDEK-Info: (?<cipherName>[A-Z0-9-]+),(?<salt>[a-fA-F0-9]+)\r?\n\r?\n)|(Comment: ""?[^\r\n]*""?\r?\n))?(?<data>([a-zA-Z0-9/+=]{1,80}\r?\n)+)(\r?\n)?-+ *END \k<keyName> *-+";
        private const string PuTTYPrivateKeyPattern = @"^(?<keyName>PuTTY-User-Key-File)-(?<version>\d+): (?<algorithmName>[\w-]+)\r?\nEncryption: (?<encryptionType>[\w-]+)\r?\nComment: (?<comment>.*?)\r?\nPublic-Lines: \d+\r?\n(?<publicKey>(([a-zA-Z0-9/+=]{1,64})\r?\n)+)(Key-Derivation: (?<argon2Type>\w+)\r?\nArgon2-Memory: (?<argon2Memory>\d+)\r?\nArgon2-Passes: (?<argon2Passes>\d+)\r?\nArgon2-Parallelism: (?<argon2Parallelism>\d+)\r?\nArgon2-Salt: (?<argon2Salt>[a-fA-F0-9]+)\r?\n)?Private-Lines: \d+\r?\n(?<data>(([a-zA-Z0-9/+=]{1,64})\r?\n)+)+Private-MAC: (?<mac>[a-fA-F0-9]+)";
        private const string CertificatePattern = @"(?<type>[-\w]+@openssh\.com)\s(?<data>[a-zA-Z0-9\/+=]*)(\s+(?<comment>.*))?";

#if NET
        [GeneratedRegex(PrivateKeyPattern, RegexOptions.Multiline | RegexOptions.ExplicitCapture)]
        private static partial Regex PrivateKeyRegex { get; }

        [GeneratedRegex(PuTTYPrivateKeyPattern, RegexOptions.Multiline | RegexOptions.ExplicitCapture)]
        private static partial Regex PuTTYPrivateKeyRegex { get; }

        [GeneratedRegex(CertificatePattern, RegexOptions.ExplicitCapture)]
        private static partial Regex CertificateRegex { get; }
#else
        private static readonly Regex PrivateKeyRegex = new Regex(PrivateKeyPattern, RegexOptions.Compiled | RegexOptions.Multiline | RegexOptions.ExplicitCapture);
        private static readonly Regex PuTTYPrivateKeyRegex = new Regex(PuTTYPrivateKeyPattern, RegexOptions.Compiled | RegexOptions.Multiline | RegexOptions.ExplicitCapture);
        private static readonly Regex CertificateRegex = new Regex(CertificatePattern, RegexOptions.Compiled | RegexOptions.ExplicitCapture);
#endif

        private readonly List<HostAlgorithm> _hostAlgorithms = new List<HostAlgorithm>();
        private Key _key;
        private bool _isDisposed;

        /// <summary>
        /// Gets the supported host algorithms for this key file.
        /// </summary>
        public IReadOnlyCollection<HostAlgorithm> HostKeyAlgorithms
        {
            get
            {
                return _hostAlgorithms;
            }
        }

        /// <summary>
        /// Gets the key.
        /// </summary>
        public Key Key
        {
            get
            {
                return _key;
            }
        }

        /// <summary>
        /// Gets the public key certificate associated with this key,
        /// or <see langword="null"/> if no certificate data
        /// has been passed to the constructor.
        /// </summary>
        public Certificate? Certificate { get; private set; }

        /// <summary>
        /// Initializes a new instance of the <see cref="PrivateKeyFile"/> class.
        /// </summary>
        /// <param name="key">The key.</param>
        public PrivateKeyFile(Key key)
        {
            ArgumentNullException.ThrowIfNull(key);

            _key = key;
            _hostAlgorithms.Add(new KeyHostAlgorithm(key.ToString(), key));
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="PrivateKeyFile"/> class.
        /// </summary>
        /// <param name="privateKey">The private key.</param>
        public PrivateKeyFile(Stream privateKey)
            : this(privateKey, passPhrase: null, certificate: null)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="PrivateKeyFile"/> class.
        /// </summary>
        /// <param name="fileName">The path of the private key file.</param>
        /// <exception cref="ArgumentNullException"><paramref name="fileName"/> is <see langword="null"/>.</exception>
        /// <remarks>
        /// This method calls <see cref="File.Open(string, FileMode)"/> internally, this method does not catch exceptions from <see cref="File.Open(string, FileMode)"/>.
        /// </remarks>
        public PrivateKeyFile(string fileName)
            : this(fileName, passPhrase: null, certificateFileName: null)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="PrivateKeyFile"/> class.
        /// </summary>
        /// <param name="fileName">The path of the private key file.</param>
        /// <param name="passPhrase">The pass phrase for the private key.</param>
        /// <exception cref="ArgumentNullException"><paramref name="fileName"/> is <see langword="null"/>.</exception>
        /// <remarks>
        /// This method calls <see cref="File.Open(string, FileMode)"/> internally, this method does not catch exceptions from <see cref="File.Open(string, FileMode)"/>.
        /// </remarks>
        public PrivateKeyFile(string fileName, string? passPhrase)
            : this(fileName, passPhrase, certificateFileName: null)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="PrivateKeyFile"/> class.
        /// </summary>
        /// <param name="fileName">The path of the private key file.</param>
        /// <param name="passPhrase">The pass phrase for the private key.</param>
        /// <param name="certificateFileName">The path of a certificate file which certifies the private key.</param>
        /// <exception cref="ArgumentNullException"><paramref name="fileName"/> is <see langword="null"/>.</exception>
        public PrivateKeyFile(string fileName, string? passPhrase, string? certificateFileName)
        {
            ArgumentNullException.ThrowIfNull(fileName);

            using (var sensitive = new SensitiveArrays())
            using (var keyFile = OpenKeyFile(fileName))
            {
                Open(keyFile, Encode(passPhrase, sensitive), sensitive);
            }

            if (certificateFileName is not null)
            {
                try
                {
                    using (var certificateFile = File.OpenRead(certificateFileName))
                    {
                        OpenCertificate(certificateFile);
                    }
                }
                catch
                {
                    // The key was built: nobody else can dispose it, and it holds a copy of its private part.
                    DisposeKey(_key);
                    throw;
                }

                Debug.Assert(Certificate is not null, $"{nameof(Certificate)} is null.");
            }

            Debug.Assert(Key is not null, $"{nameof(Key)} is null.");
            Debug.Assert(HostKeyAlgorithms.Count > 0, $"{nameof(HostKeyAlgorithms)} is not set.");
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="PrivateKeyFile"/> class.
        /// </summary>
        /// <param name="privateKey">The private key.</param>
        /// <param name="passPhrase">The pass phrase.</param>
        /// <exception cref="ArgumentNullException"><paramref name="privateKey"/> is <see langword="null"/>.</exception>
        public PrivateKeyFile(Stream privateKey, string? passPhrase)
            : this(privateKey, passPhrase, certificate: null)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="PrivateKeyFile"/> class.
        /// </summary>
        /// <param name="privateKey">The private key.</param>
        /// <param name="passPhrase">The pass phrase for the private key.</param>
        /// <param name="certificate">A certificate which certifies the private key.</param>
        public PrivateKeyFile(Stream privateKey, string? passPhrase, Stream? certificate)
        {
            ArgumentNullException.ThrowIfNull(privateKey);

            using (var sensitive = new SensitiveArrays())
            {
                Open(privateKey, Encode(passPhrase, sensitive), sensitive);
            }

            if (certificate is not null)
            {
                try
                {
                    OpenCertificate(certificate);
                }
                catch
                {
                    // The key was built: nobody else can dispose it, and it holds a copy of its private part.
                    DisposeKey(_key);
                    throw;
                }

                Debug.Assert(Certificate is not null, $"{nameof(Certificate)} is null.");
            }

            Debug.Assert(Key is not null, $"{nameof(Key)} is null.");
            Debug.Assert(HostKeyAlgorithms.Count > 0, $"{nameof(HostKeyAlgorithms)} is not set.");
        }

        // With the pass phrase in UTF-8 (FromFile and FromStream). Private: a public constructor overloaded with a span
        // would make 'new PrivateKeyFile(stream, null)' ambiguous for the callers.
        private PrivateKeyFile(Stream privateKey, ReadOnlySpan<byte> passPhrase)
        {
            using (var sensitive = new SensitiveArrays())
            {
                Open(privateKey, passPhrase.IsEmpty ? null : sensitive.Copy("passphrase", passPhrase), sensitive);
            }

            Debug.Assert(Key is not null, $"{nameof(Key)} is null.");
            Debug.Assert(HostKeyAlgorithms.Count > 0, $"{nameof(HostKeyAlgorithms)} is not set.");
        }

        /// <summary>
        /// Opens a private key file whose pass phrase is given in UTF-8.
        /// </summary>
        /// <param name="fileName">The path of the private key file.</param>
        /// <param name="passPhrase">The pass phrase for the private key, in UTF-8; empty if there is none.</param>
        /// <returns>The private key file.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="fileName"/> is <see langword="null"/>.</exception>
        /// <remarks>
        /// The pass phrase does not need to become a <see cref="string"/>, which cannot be cleared: the copy that is
        /// made of it while the key is read is cleared, and the bytes of the caller are not kept nor cleared.
        /// </remarks>
        public static PrivateKeyFile FromFile(string fileName, ReadOnlySpan<byte> passPhrase)
        {
            ArgumentNullException.ThrowIfNull(fileName);

            using (var keyFile = OpenKeyFile(fileName))
            {
                return new PrivateKeyFile(keyFile, passPhrase);
            }
        }

        /// <summary>
        /// Opens a private key whose pass phrase is given in UTF-8.
        /// </summary>
        /// <param name="privateKey">The private key.</param>
        /// <param name="passPhrase">The pass phrase for the private key, in UTF-8; empty if there is none.</param>
        /// <returns>The private key file.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="privateKey"/> is <see langword="null"/>.</exception>
        /// <remarks>
        /// The pass phrase does not need to become a <see cref="string"/>, which cannot be cleared: the copy that is
        /// made of it while the key is read is cleared, and the bytes of the caller are not kept nor cleared.
        /// </remarks>
        public static PrivateKeyFile FromStream(Stream privateKey, ReadOnlySpan<byte> passPhrase)
        {
            ArgumentNullException.ThrowIfNull(privateKey);

            return new PrivateKeyFile(privateKey, passPhrase);
        }

        // Without a buffer of the stream: the bytes go straight to the array that Open reads them into, which is cleared.
        private static FileStream OpenKeyFile(string fileName)
        {
            return new FileStream(fileName, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1);
        }

        // The pass phrase in UTF-8, in an array that is cleared with the others of the reading.
        private static byte[]? Encode(string? passPhrase, SensitiveArrays sensitive)
        {
            if (passPhrase is null)
            {
                return null;
            }

            var bytes = sensitive.Allocate("passphrase", System.Text.Encoding.UTF8.GetByteCount(passPhrase));
            _ = System.Text.Encoding.UTF8.GetBytes(passPhrase, 0, passPhrase.Length, bytes, 0);
            return bytes;
        }

        // The whole stream, in pinned arrays that are cleared with the others of the reading (a StreamReader would leave the
        // file in buffers of its own).
        private static (byte[] Array, int Length) ReadAll(Stream stream, SensitiveArrays sensitive)
        {
            // With the length of the stream, one array with room for one more byte (to see the end); without it, one that
            // doubles, and every one is cleared with the others.
            var array = sensitive.Allocate("file", stream.CanSeek ? (int)Math.Min(stream.Length - stream.Position + 1, int.MaxValue) : 1024);
            var length = 0;

            while (true)
            {
                if (length == array.Length)
                {
                    var larger = sensitive.Allocate("file", array.Length * 2);
                    Buffer.BlockCopy(array, 0, larger, 0, length);
                    array = larger;
                }

                var read = stream.Read(array, length, array.Length - length);

                if (read == 0)
                {
                    return (array, length);
                }

                length += read;
            }
        }

        private static ReadOnlySpan<byte> Utf8ByteOrderMark
        {
            get { return [0xEF, 0xBB, 0xBF]; }
        }

        private static ReadOnlySpan<byte> Utf32LittleEndianByteOrderMark
        {
            get { return [0xFF, 0xFE, 0x00, 0x00]; }
        }

        private static ReadOnlySpan<byte> Utf16LittleEndianByteOrderMark
        {
            get { return [0xFF, 0xFE]; }
        }

        private static ReadOnlySpan<byte> Utf16BigEndianByteOrderMark
        {
            get { return [0xFE, 0xFF]; }
        }

        private static ReadOnlySpan<byte> Utf32BigEndianByteOrderMark
        {
            get { return [0x00, 0x00, 0xFE, 0xFF]; }
        }

        // What StreamReader did: UTF-8 unless the file starts with the byte order mark of another encoding, which is skipped.
        private static string Decode(byte[] array, int length)
        {
            var bytes = array.AsSpan(0, length);

            if (bytes.StartsWith(Utf8ByteOrderMark))
            {
                return System.Text.Encoding.UTF8.GetString(array, 3, length - 3);
            }

            if (bytes.StartsWith(Utf32LittleEndianByteOrderMark))
            {
                return System.Text.Encoding.UTF32.GetString(array, 4, length - 4);
            }

            if (bytes.StartsWith(Utf16LittleEndianByteOrderMark))
            {
                return System.Text.Encoding.Unicode.GetString(array, 2, length - 2);
            }

            if (bytes.StartsWith(Utf16BigEndianByteOrderMark))
            {
                return System.Text.Encoding.BigEndianUnicode.GetString(array, 2, length - 2);
            }

            if (bytes.StartsWith(Utf32BigEndianByteOrderMark))
            {
                return new System.Text.UTF32Encoding(bigEndian: true, byteOrderMark: true).GetString(array, 4, length - 4);
            }

            return System.Text.Encoding.UTF8.GetString(array, 0, length);
        }

        // Like Extensions.TrimLeadingZeros, without a copy: all zeros are kept as they are.
        private static ReadOnlySpan<byte> TrimLeadingZeros(ReadOnlySpan<byte> value)
        {
            for (var i = 0; i < value.Length; i++)
            {
                if (value[i] != 0)
                {
                    return value.Slice(i);
                }
            }

            return value;
        }

        // The data in base64 decoded into a pinned array of its exact length, cleared with the others of the reading.
        private static byte[] FromBase64(string data, SensitiveArrays sensitive)
        {
#if NET
            // The length that the data decodes to: three bytes for every four characters that are not white space (which
            // Convert skips), less one for each '=' that pads the end.
            var characters = 0;
            var padding = 0;

            foreach (var c in data)
            {
                if (c is ' ' or '\t' or '\r' or '\n')
                {
                    continue;
                }

                characters++;
                padding = c == '=' ? padding + 1 : 0;
            }

            var decoded = sensitive.Allocate("data", characters % 4 == 0 ? (characters / 4 * 3) - Math.Min(padding, 2) : 0);

            if (characters % 4 != 0 || !Convert.TryFromBase64String(data, decoded, out var written) || written != decoded.Length)
            {
                // Throws the FormatException that tells what is wrong with the data.
                _ = Convert.FromBase64String(data);
                throw new FormatException("The data of the key is not valid base64.");
            }

            return decoded;
#else
            return sensitive.Add("data", Convert.FromBase64String(data));
#endif
        }

        /// <summary>
        /// Opens the specified private key.
        /// </summary>
        /// <param name="privateKey">The private key.</param>
        /// <param name="passPhrase">The pass phrase in UTF-8, in an array of <paramref name="sensitive"/>.</param>
        /// <param name="sensitive">The arrays of the reading, cleared when it ends.</param>
        /// <remarks>
        /// The text of the file becomes a <see cref="string"/> for the regular expressions, and so do its parts: those
        /// cannot be cleared.
        /// </remarks>
        [MemberNotNull(nameof(_key))]
        private void Open(Stream privateKey, byte[]? passPhrase, SensitiveArrays sensitive)
        {
            Debug.Assert(privateKey is not null, "Should have validated not-null in the constructor.");

            Match privateKeyMatch;

            var (fileBytes, fileLength) = ReadAll(privateKey, sensitive);
            var text = Decode(fileBytes, fileLength);
            if (text.StartsWith("PuTTY-User-Key-File", StringComparison.Ordinal))
            {
                privateKeyMatch = PuTTYPrivateKeyRegex.Match(text);
            }
            else
            {
                privateKeyMatch = PrivateKeyRegex.Match(text);
            }

            if (!privateKeyMatch.Success)
            {
                throw new SshException("Invalid private key file.");
            }

            var keyName = privateKeyMatch.Result("${keyName}");
            var data = privateKeyMatch.Result("${data}");
            var binaryData = FromBase64(data, sensitive);

            IPrivateKeyParser parser;
            switch (keyName)
            {
                case "RSA PRIVATE KEY":
                case "EC PRIVATE KEY":
                    var cipherName = privateKeyMatch.Result("${cipherName}");
                    var salt = privateKeyMatch.Result("${salt}");
                    parser = new PKCS1(cipherName, salt, keyName, binaryData, passPhrase, sensitive);
                    break;
                case "PRIVATE KEY":
                    parser = new PKCS8(encrypted: false, binaryData, passPhrase, sensitive);
                    break;
                case "ENCRYPTED PRIVATE KEY":
                    parser = new PKCS8(encrypted: true, binaryData, passPhrase, sensitive);
                    break;
                case "OPENSSH PRIVATE KEY":
                    parser = new OpenSSH(binaryData, passPhrase, sensitive);
                    break;
                case "SSH2 ENCRYPTED PRIVATE KEY":
                    parser = new SSHCOM(binaryData, passPhrase, sensitive);
                    break;
                case "PuTTY-User-Key-File":
                    var version = privateKeyMatch.Result("${version}");
                    var algorithmName = privateKeyMatch.Result("${algorithmName}");
                    var encryptionType = privateKeyMatch.Result("${encryptionType}");
                    var comment = privateKeyMatch.Result("${comment}");
                    var publicKey = privateKeyMatch.Result("${publicKey}");
                    var argon2Type = privateKeyMatch.Result("${argon2Type}");
                    var argon2Memory = privateKeyMatch.Result("${argon2Memory}");
                    var argon2Passes = privateKeyMatch.Result("${argon2Passes}");
                    var argon2Parallelism = privateKeyMatch.Result("${argon2Parallelism}");
                    var argon2Salt = privateKeyMatch.Result("${argon2Salt}");
                    var mac = privateKeyMatch.Result("${mac}");

                    parser = new PuTTY(
                        version,
                        algorithmName,
                        encryptionType,
                        comment,
                        Convert.FromBase64String(publicKey),
                        argon2Type,
                        argon2Salt,
                        argon2Passes,
                        argon2Memory,
                        argon2Parallelism,
                        binaryData,
                        mac,
                        passPhrase,
                        sensitive);
                    break;
                default:
                    throw new NotSupportedException(string.Format(CultureInfo.CurrentCulture, "Key '{0}' is not supported.", keyName));
            }

            _key = parser.Parse();

            if (_key is RsaKey rsaKey)
            {
                _hostAlgorithms.Add(new KeyHostAlgorithm("ssh-rsa", _key));
                _hostAlgorithms.Add(new KeyHostAlgorithm("rsa-sha2-512", _key, new RsaDigitalSignature(rsaKey, HashAlgorithmName.SHA512)));
                _hostAlgorithms.Add(new KeyHostAlgorithm("rsa-sha2-256", _key, new RsaDigitalSignature(rsaKey, HashAlgorithmName.SHA256)));
            }
            else
            {
                _hostAlgorithms.Add(new KeyHostAlgorithm(_key.ToString(), _key));
            }
        }

        /// <summary>
        /// Opens the specified certificate.
        /// </summary>
        /// <param name="certificate">The certificate.</param>
        private void OpenCertificate(Stream certificate)
        {
            Debug.Assert(certificate is not null, "Should have validated not-null in the constructor.");

            Match certificateMatch;

            using (var sr = new StreamReader(certificate))
            {
                var text = sr.ReadToEnd();
                certificateMatch = CertificateRegex.Match(text);
            }

            if (!certificateMatch.Success)
            {
                throw new SshException("Invalid certificate file.");
            }

            var data = certificateMatch.Result("${data}");

            Certificate = new Certificate(Convert.FromBase64String(data));

            Debug.Assert(Key is not null, $"{nameof(Key)} should have been initialised already.");

            if (!Certificate.Key.Public.SequenceEqual(Key.Public))
            {
                throw new ArgumentException("The supplied certificate does not certify the supplied key.");
            }

            if (Key is RsaKey rsaKey)
            {
                Debug.Assert(Certificate.Key is RsaKey,
                    $"Expected {nameof(Certificate)}.{nameof(Certificate.Key)} to be {nameof(RsaKey)} but was {Certificate.Key?.GetType()}");

                _hostAlgorithms.Insert(0, new CertificateHostAlgorithm("ssh-rsa-cert-v01@openssh.com", Key, Certificate));

                _hostAlgorithms.Insert(0, new CertificateHostAlgorithm(
                    "rsa-sha2-256-cert-v01@openssh.com",
                    Key,
                    Certificate,
                    new RsaDigitalSignature(rsaKey, HashAlgorithmName.SHA256)));

                _hostAlgorithms.Insert(0, new CertificateHostAlgorithm(
                    "rsa-sha2-512-cert-v01@openssh.com",
                    Key,
                    Certificate,
                    new RsaDigitalSignature(rsaKey, HashAlgorithmName.SHA512)));
            }
            else
            {
                _hostAlgorithms.Insert(0, new CertificateHostAlgorithm(Certificate.Name, Key, Certificate));
            }
        }

        /// <summary>
        /// Performs application-defined tasks associated with freeing, releasing, or resetting unmanaged resources.
        /// </summary>
        public void Dispose()
        {
            Dispose(disposing: true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Releases unmanaged and - optionally - managed resources.
        /// </summary>
        /// <param name="disposing"><see langword="true"/> to release both managed and unmanaged resources; <see langword="false"/> to release only unmanaged resources.</param>
        protected virtual void Dispose(bool disposing)
        {
            if (_isDisposed)
            {
                return;
            }

            if (disposing && _key is IDisposable disposableKey)
            {
                disposableKey.Dispose();

                _isDisposed = true;
            }
        }

        // A key that was built for a reading that fails afterwards: what it keeps of the private part is cleared.
        private static void DisposeKey(Key key)
        {
            if (key is IDisposable disposable)
            {
                disposable.Dispose();
            }
        }

        /// <summary>
        /// Represents private key parser.
        /// </summary>
        private interface IPrivateKeyParser
        {
            /// <summary>
            /// Parses the private key.
            /// </summary>
            /// <returns>The <see cref="Key"/>.</returns>
            Key Parse();
        }
    }
}
