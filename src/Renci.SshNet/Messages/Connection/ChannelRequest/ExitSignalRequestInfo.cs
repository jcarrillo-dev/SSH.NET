using System.Text;

namespace Renci.SshNet.Messages.Connection
{
    /// <summary>
    /// Represents "exit-signal" type channel request information.
    /// </summary>
    internal sealed class ExitSignalRequestInfo : RequestInfo
    {
        private byte[] _signalName;
        private byte[] _errorMessage;
        private byte[] _language;

        /// <summary>
        /// Channel request name.
        /// </summary>
        public const string Name = "exit-signal";

        /// <summary>
        /// Gets the name of the request.
        /// </summary>
        /// <value>
        /// The name of the request.
        /// </value>
        public override string RequestName
        {
            get { return Name; }
        }

        /// <summary>
        /// Gets the name of the signal.
        /// </summary>
        /// <value>
        /// The name of the signal, as the server sent it: decoded as UTF-8, with each byte that is not part of valid UTF-8 as
        /// the character with its value (U+0080 to U+00FF).
        /// </value>
        /// <remarks>
        /// The server names the signal (RFC 4254, section 6.10) and the application that quotes the name masks, cuts and escapes
        /// it. Decoded as ASCII, each byte that is not ASCII came as '?': a secret with such characters that the server repeats
        /// in the name no longer matched what the application masks, and the rest of it came in the clear. A byte that does not
        /// decode is neither dropped nor replaced, and what is valid UTF-8 around it (such a secret) comes as it was sent.
        /// </remarks>
        public string SignalName
        {
            get { return DecodeName(_signalName); }
            private set { _signalName = Utf8.GetBytes(value); }
        }

        /// <summary>
        /// Gets a value indicating whether core is dumped.
        /// </summary>
        /// <value>
        /// <see langword="true"/> if core is dumped; otherwise, <see langword="false"/>.
        /// </value>
        public bool CoreDumped { get; private set; }

        /// <summary>
        /// Gets the error message.
        /// </summary>
        public string ErrorMessage
        {
            get { return Utf8.GetString(_errorMessage, 0, _errorMessage.Length); }
            private set { _errorMessage = Utf8.GetBytes(value); }
        }

        /// <summary>
        /// Gets message language.
        /// </summary>
        public string Language
        {
            get { return Utf8.GetString(_language, 0, _language.Length); }
            private set { _language = Utf8.GetBytes(value); }
        }

        protected override int BufferCapacity
        {
            get
            {
                var capacity = base.BufferCapacity;
                capacity += 4; // SignalName length
                capacity += _signalName.Length; // SignalName
                capacity += 1; // CoreDumped
                capacity += 4; // ErrorMessage length
                capacity += _errorMessage.Length; // ErrorMessage
                capacity += 4; // Language length
                capacity += _language.Length; // Language
                return capacity;
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="ExitSignalRequestInfo"/> class.
        /// </summary>
        public ExitSignalRequestInfo()
        {
            WantReply = false;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="ExitSignalRequestInfo"/> class.
        /// </summary>
        /// <param name="signalName">Name of the signal.</param>
        /// <param name="coreDumped">if set to <see langword="true"/> then core is dumped.</param>
        /// <param name="errorMessage">The error message.</param>
        /// <param name="language">The language.</param>
        public ExitSignalRequestInfo(string signalName, bool coreDumped, string errorMessage, string language)
            : this()
        {
            SignalName = signalName;
            CoreDumped = coreDumped;
            ErrorMessage = errorMessage;
            Language = language;
        }

        private static string DecodeName(byte[] bytes)
        {
            var name = new StringBuilder(bytes.Length);
            var start = 0;
            var i = 0;
            while (i < bytes.Length)
            {
                var length = Utf8SequenceLength(bytes, i);
                if (length > 0)
                {
                    i += length;
                    continue;
                }

                _ = name.Append(Utf8.GetString(bytes, start, i - start)).Append((char)bytes[i]);
                i++;
                start = i;
            }

            return name.Append(Utf8.GetString(bytes, start, bytes.Length - start)).ToString();
        }

        // The length of the well-formed UTF-8 sequence that starts at 'index' (RFC 3629, section 4), or 0 if none starts there.
        private static int Utf8SequenceLength(byte[] bytes, int index)
        {
            var first = bytes[index];
            if (first < 0x80)
            {
                return 1;
            }

            int length;
            byte low = 0x80;
            byte high = 0xBF;
            if (first is >= 0xC2 and <= 0xDF)
            {
                length = 2;
            }
            else if (first is >= 0xE0 and <= 0xEF)
            {
                length = 3;
                if (first == 0xE0)
                {
                    low = 0xA0;
                }
                else if (first == 0xED)
                {
                    high = 0x9F;
                }
            }
            else if (first is >= 0xF0 and <= 0xF4)
            {
                length = 4;
                if (first == 0xF0)
                {
                    low = 0x90;
                }
                else if (first == 0xF4)
                {
                    high = 0x8F;
                }
            }
            else
            {
                return 0;
            }

            if (index + length > bytes.Length)
            {
                return 0;
            }

            if (bytes[index + 1] < low || bytes[index + 1] > high)
            {
                return 0;
            }

            for (var k = 2; k < length; k++)
            {
                if (bytes[index + k] is < 0x80 or > 0xBF)
                {
                    return 0;
                }
            }

            return length;
        }

        /// <summary>
        /// Called when type specific data need to be loaded.
        /// </summary>
        protected override void LoadData()
        {
            base.LoadData();

            _signalName = ReadBinary();
            CoreDumped = ReadBoolean();
            _errorMessage = ReadBinary();
            _language = ReadBinary();
        }

        /// <summary>
        /// Called when type specific data need to be saved.
        /// </summary>
        protected override void SaveData()
        {
            base.SaveData();

            WriteBinaryString(_signalName);
            Write(CoreDumped);
            Write(_errorMessage);
            Write(_language);
        }
    }
}
