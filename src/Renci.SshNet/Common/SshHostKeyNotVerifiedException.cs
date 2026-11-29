using System;
#if NETFRAMEWORK
using System.Runtime.Serialization;
#endif // NETFRAMEWORK

using Renci.SshNet.Messages.Transport;

namespace Renci.SshNet.Common
{
    /// <summary>
    /// The exception that is thrown when the host key of the server could not be verified: its signature of the exchange
    /// hash is not valid, or a handler of <see cref="BaseClient.HostKeyReceived"/> did not trust it.
    /// </summary>
#if NETFRAMEWORK
    [Serializable]
#endif // NETFRAMEWORK
    public class SshHostKeyNotVerifiedException : SshHostKeyException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyNotVerifiedException"/> class.
        /// </summary>
        public SshHostKeyNotVerifiedException()
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyNotVerifiedException"/> class.
        /// </summary>
        /// <param name="message">The message.</param>
        public SshHostKeyNotVerifiedException(string message)
            : base(message)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyNotVerifiedException"/> class.
        /// </summary>
        /// <param name="message">The message.</param>
        /// <param name="disconnectReasonCode">The disconnect reason code.</param>
        public SshHostKeyNotVerifiedException(string message, DisconnectReason disconnectReasonCode)
            : base(message, disconnectReasonCode)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyNotVerifiedException"/> class.
        /// </summary>
        /// <param name="message">The message.</param>
        /// <param name="innerException">The inner exception.</param>
        public SshHostKeyNotVerifiedException(string message, Exception innerException)
            : base(message, innerException)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyNotVerifiedException"/> class.
        /// </summary>
        /// <param name="message">The message.</param>
        /// <param name="disconnectReasonCode">The disconnect reason code.</param>
        /// <param name="innerException">The inner exception.</param>
        public SshHostKeyNotVerifiedException(string message, DisconnectReason disconnectReasonCode, Exception innerException)
            : base(message, disconnectReasonCode, innerException)
        {
        }

#if NETFRAMEWORK
        /// <summary>
        /// Initializes a new instance of the <see cref="SshHostKeyNotVerifiedException"/> class.
        /// </summary>
        /// <param name="info">The <see cref="SerializationInfo"/> that holds the serialized object data about the exception being thrown.</param>
        /// <param name="context">The <see cref="StreamingContext"/> that contains contextual information about the source or destination.</param>
        /// <exception cref="ArgumentNullException">The <paramref name="info"/> parameter is <see langword="null"/>.</exception>
        /// <exception cref="SerializationException">The class name is <see langword="null"/> or <see cref="Exception.HResult"/> is zero (0). </exception>
        protected SshHostKeyNotVerifiedException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
#endif // NETFRAMEWORK
    }
}
