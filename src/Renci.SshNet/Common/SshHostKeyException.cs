using System;
#if NETFRAMEWORK
using System.Runtime.Serialization;
#endif // NETFRAMEWORK

using Renci.SshNet.Messages.Transport;

namespace Renci.SshNet.Common
{
    /// <summary>
    /// The exception that is thrown when the host key phase of the key exchange fails, so that the failure can be told
    /// apart from other connection errors without looking at its message: see <see cref="SshNoMatchingHostKeyAlgorithmException"/>
    /// and <see cref="SshHostKeyNotVerifiedException"/>.
    /// </summary>
#if NETFRAMEWORK
    [Serializable]
#endif // NETFRAMEWORK
    public class SshHostKeyException : SshConnectionException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyException"/> class.
        /// </summary>
        public SshHostKeyException()
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyException"/> class.
        /// </summary>
        /// <param name="message">The message.</param>
        public SshHostKeyException(string message)
            : base(message)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyException"/> class.
        /// </summary>
        /// <param name="message">The message.</param>
        /// <param name="disconnectReasonCode">The disconnect reason code.</param>
        public SshHostKeyException(string message, DisconnectReason disconnectReasonCode)
            : base(message, disconnectReasonCode)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyException"/> class.
        /// </summary>
        /// <param name="message">The message.</param>
        /// <param name="innerException">The inner exception.</param>
        public SshHostKeyException(string message, Exception innerException)
            : base(message, innerException)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyException"/> class.
        /// </summary>
        /// <param name="message">The message.</param>
        /// <param name="disconnectReasonCode">The disconnect reason code.</param>
        /// <param name="innerException">The inner exception.</param>
        public SshHostKeyException(string message, DisconnectReason disconnectReasonCode, Exception innerException)
            : base(message, disconnectReasonCode, innerException)
        {
        }

#if NETFRAMEWORK
        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyException"/> class.
        /// </summary>
        /// <param name="info">The <see cref="SerializationInfo"/> that holds the serialized object data about the exception being thrown.</param>
        /// <param name="context">The <see cref="StreamingContext"/> that contains contextual information about the source or destination.</param>
        /// <exception cref="ArgumentNullException">The <paramref name="info"/> parameter is <see langword="null"/>.</exception>
        /// <exception cref="SerializationException">The class name is <see langword="null"/> or <see cref="Exception.HResult"/> is zero (0). </exception>
        protected SshHostKeyException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
#endif // NETFRAMEWORK
    }
}
