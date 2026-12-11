#nullable enable
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Renci.SshNet.Common
{
    /// <summary>
    /// A name or a text that the server sent, for the message of an exception of the library: what is not printable
    /// US-ASCII is escaped, so that the server cannot break the message into lines, send terminal escapes or write
    /// sentences of its own inside it, and it is cut, so that the message stays short. Before the host key is verified,
    /// anyone in the middle can be that server.
    /// </summary>
    /// <remarks>
    /// A character that is not kept is written as <c>\xNN</c> (or <c>\uNNNN</c> above U+00FF), and the backslash as
    /// <c>\\</c>, so that an escape cannot be faked. What is cut ends in <c>...</c>. The exceptions that quote a free text
    /// of the server keep it also as it came (<see cref="SftpException.ServerErrorMessage"/>,
    /// <see cref="SshConnectionException.DisconnectDescription"/>), for an application that treats it its own way.
    /// </remarks>
    internal static class ServerText
    {
        /// <summary>
        /// The longest name that is quoted whole: names are printable US-ASCII, at most 64 characters (RFC 4251, section 6).
        /// </summary>
        internal const int MaximumNameLength = 64;

        /// <summary>
        /// The names of a name-list that are quoted; the rest are counted.
        /// </summary>
        internal const int MaximumNames = 32;

        /// <summary>
        /// The longest free text that is quoted whole.
        /// </summary>
        internal const int MaximumTextLength = 256;

        /// <summary>
        /// A name (of an algorithm, an extension, a channel type...): it keeps the printable US-ASCII of an SSH name,
        /// without the space, and it is cut after <see cref="MaximumNameLength"/> characters.
        /// </summary>
        /// <param name="name">The name that the server sent.</param>
        /// <returns>The name, escaped and cut; empty if it is <see langword="null"/>.</returns>
        public static string Name(string? name)
        {
            return Escape(name, MaximumNameLength, isSpaceKept: false);
        }

        /// <summary>
        /// A name-list: the first <see cref="MaximumNames"/> names, each one as <see cref="Name(string)"/> and separated by
        /// commas, and how many more there are.
        /// </summary>
        /// <param name="names">The names that the server sent.</param>
        /// <returns>The names, escaped and cut.</returns>
        public static string NameList(IEnumerable<string?> names)
        {
            var builder = new StringBuilder();
            var count = 0;

            foreach (var name in names)
            {
                if (count < MaximumNames)
                {
                    if (count > 0)
                    {
                        _ = builder.Append(',');
                    }

                    _ = builder.Append(Name(name));
                }

                count++;
            }

            if (count > MaximumNames)
            {
                _ = builder.Append(" and ").Append((count - MaximumNames).ToString(CultureInfo.InvariantCulture)).Append(" more");
            }

            return builder.ToString();
        }

        /// <summary>
        /// A free text (the description of a disconnection, the error of an SFTP or SCP server, the prompt of a
        /// keyboard-interactive request): it keeps the printable US-ASCII and the space, and it is cut
        /// after <see cref="MaximumTextLength"/> characters.
        /// </summary>
        /// <param name="text">The text that the server sent.</param>
        /// <returns>The text, escaped and cut; empty if it is <see langword="null"/>.</returns>
        public static string Text(string? text)
        {
            return Escape(text, MaximumTextLength, isSpaceKept: true);
        }

        private static string Escape(string? value, int maximumLength, bool isSpaceKept)
        {
            if (value is null)
            {
                return string.Empty;
            }

            var length = value.Length > maximumLength ? maximumLength : value.Length;
            var builder = new StringBuilder(length + 3);

            for (var i = 0; i < length; i++)
            {
                var c = value[i];

                if (c == '\\')
                {
                    _ = builder.Append(@"\\");
                }
                else if ((c > ' ' && c < '\x7f') || (c == ' ' && isSpaceKept))
                {
                    _ = builder.Append(c);
                }
                else if (c <= '\xff')
                {
                    _ = builder.Append(@"\x").Append(((int)c).ToString("x2", CultureInfo.InvariantCulture));
                }
                else
                {
                    _ = builder.Append(@"\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                }
            }

            if (value.Length > maximumLength)
            {
                _ = builder.Append("...");
            }

            return builder.ToString();
        }
    }
}
