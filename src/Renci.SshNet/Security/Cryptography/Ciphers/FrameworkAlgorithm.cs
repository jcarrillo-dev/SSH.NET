#nullable enable
using System;
using System.Security.Cryptography;

using Renci.SshNet.Common;

namespace Renci.SshNet.Security.Cryptography.Ciphers
{
    /// <summary>
    /// What the ciphers that use an algorithm of the framework share so that they leave no copy behind of their IV or of
    /// what they decrypt: the private section of a key file is decrypted with them, and its IV is derived from its pass
    /// phrase.
    /// </summary>
    internal static class FrameworkAlgorithm
    {
        /// <summary>
        /// Sets the IV of <paramref name="algorithm"/> from the first <paramref name="length"/> bytes of
        /// <paramref name="iv"/>. The algorithm copies it: a shorter copy made for it here is cleared afterwards.
        /// </summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <param name="iv">The IV, at least <paramref name="length"/> bytes long.</param>
        /// <param name="length">The length of the IV of the algorithm.</param>
        public static void SetIV(SymmetricAlgorithm algorithm, byte[] iv, int length)
        {
            if (iv.Length == length)
            {
                algorithm.IV = iv;
                return;
            }

            var first = iv.Take(length);

            try
            {
                algorithm.IV = first;
            }
            finally
            {
                first.AsSpan().Clear();
            }
        }

#if NET
        /// <summary>
        /// Decrypts with the padding, the mode and the IV of <paramref name="algorithm"/>, from the IV each time (as
        /// <see cref="ICryptoTransform.TransformFinalBlock(byte[], int, int)"/> does), straight into
        /// <paramref name="destination"/>: without the array that TransformFinalBlock creates for the plaintext.
        /// </summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <param name="source">The ciphertext.</param>
        /// <param name="destination">Where the plaintext goes.</param>
        /// <returns>The length of the plaintext.</returns>
        public static int DecryptPadded(SymmetricAlgorithm algorithm, ReadOnlySpan<byte> source, Span<byte> destination)
        {
            int bytesWritten;
            bool isDecrypted;

            if (algorithm.Mode == System.Security.Cryptography.CipherMode.CBC)
            {
                isDecrypted = algorithm.TryDecryptCbc(source, algorithm.IV, destination, out bytesWritten, algorithm.Padding);
            }
            else if (algorithm.Mode == System.Security.Cryptography.CipherMode.CFB)
            {
                isDecrypted = algorithm.TryDecryptCfb(source, algorithm.IV, destination, out bytesWritten, algorithm.Padding, algorithm.FeedbackSize);
            }
            else if (algorithm.Mode == System.Security.Cryptography.CipherMode.ECB)
            {
                isDecrypted = algorithm.TryDecryptEcb(source, destination, algorithm.Padding, out bytesWritten);
            }
            else
            {
                throw new NotSupportedException($"Padding is not supported with {algorithm.Mode}.");
            }

            if (!isDecrypted)
            {
                throw new ArgumentException("The destination is too short for the decrypted data.", nameof(destination));
            }

            return bytesWritten;
        }
#endif
    }
}
