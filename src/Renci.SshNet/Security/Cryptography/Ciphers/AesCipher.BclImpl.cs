#nullable enable
using System;
using System.Diagnostics;
using System.Security.Cryptography;

using Renci.SshNet.Common;

namespace Renci.SshNet.Security.Cryptography.Ciphers
{
    public partial class AesCipher
    {
        private sealed class BclImpl : BlockCipher, IDisposable
        {
            private readonly Aes _aes;
            private readonly ICryptoTransform _encryptor;
            private readonly ICryptoTransform _decryptor;

            public BclImpl(
                byte[] key,
                byte[] iv,
                System.Security.Cryptography.CipherMode cipherMode,
                PaddingMode paddingMode)
                : base(key, 16, mode: null, padding: null)
            {
                var aes = Aes.Create();
                aes.Key = key;

                if (cipherMode != System.Security.Cryptography.CipherMode.ECB)
                {
                    ArgumentNullException.ThrowIfNull(iv);

                    // The algorithm keeps a copy of its own: no other one is left here (the IV of a key file is derived from
                    // its pass phrase).
                    FrameworkAlgorithm.SetIV(aes, iv, 16);
                }

                aes.Mode = cipherMode;
                aes.Padding = paddingMode;
                aes.FeedbackSize = 128; // We use CFB128
                _aes = aes;
                _encryptor = aes.CreateEncryptor();
                _decryptor = aes.CreateDecryptor();
            }

            public override byte[] Encrypt(byte[] input, int offset, int length)
            {
                return Transform(_encryptor, input, offset, length, output: null, 0, out _);
            }

            public override int Encrypt(byte[] input, int offset, int length, byte[] output, int outputOffset)
            {
                _ = Transform(_encryptor, input, offset, length, output, outputOffset, out var bytesWritten);

                return bytesWritten;
            }

            public override byte[] Decrypt(byte[] input, int offset, int length)
            {
                return Transform(_decryptor, input, offset, length, output: null, 0, out _);
            }

            public override int Decrypt(byte[] input, int offset, int length, byte[] output, int outputOffset)
            {
                if (_aes.Padding != PaddingMode.None)
                {
                    return DecryptPadded(input, offset, length, output, outputOffset);
                }

                _ = Transform(_decryptor, input, offset, length, output, outputOffset, out var bytesWritten);

                return bytesWritten;
            }

            // With padding (the keys of PKCS#1 files): the plaintext goes straight into the array of the caller, which
            // may be pinned, without the array that TransformFinalBlock creates for it and leaves behind. A padded
            // decryption starts from the IV each time, as TransformFinalBlock does.
            private int DecryptPadded(byte[] input, int offset, int length, byte[] output, int outputOffset)
            {
#if NET
                return FrameworkAlgorithm.DecryptPadded(_aes, input.AsSpan(offset, length), output.AsSpan(outputOffset));
#else
                var plaintext = _decryptor.TransformFinalBlock(input, offset, length);

                try
                {
                    plaintext.AsSpan().CopyTo(output.AsSpan(outputOffset));
                    return plaintext.Length;
                }
                finally
                {
                    plaintext.AsSpan().Clear();
                }
#endif
            }

            private byte[] Transform(ICryptoTransform transform, byte[] input, int offset, int length, byte[]? output, int outputOffset, out int bytesWritten)
            {
                if (_aes.Padding != PaddingMode.None)
                {
                    // If padding has been specified, call TransformFinalBlock to apply
                    // the padding and reset the state.

                    var finalBlock = transform.TransformFinalBlock(input, offset, length);

                    if (output is not null)
                    {
                        finalBlock.AsSpan().CopyTo(output.AsSpan(outputOffset));
                    }

                    bytesWritten = finalBlock.Length;

                    return finalBlock;
                }

                // Otherwise, (the most important case) assume this instance is
                // used for one direction of an SSH connection, whereby the
                // encrypted data in all packets are considered a single data
                // stream i.e. we do not want to reset the state between calls to Decrypt.

                byte[]? tmp = null;

                var paddingLength = 0;
                if (length % BlockSize > 0)
                {
                    if (_aes.Mode is System.Security.Cryptography.CipherMode.CFB or System.Security.Cryptography.CipherMode.OFB)
                    {
                        // Manually pad the input for cfb and ofb cipher mode as BCL doesn't support partial block.
                        // See https://github.com/dotnet/runtime/blob/e7d837da5b1aacd9325a8b8f2214cfaf4d3f0ff6/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/SymmetricPadding.cs#L20-L21
                        paddingLength = BlockSize - (length % BlockSize);

                        tmp = PinnedArrayPool.Allocate(length + paddingLength);

                        input.AsSpan(offset, length).CopyTo(tmp);
                    }
                }

                output ??= new byte[length];

                if (tmp is not null)
                {
                    try
                    {
                        bytesWritten = transform.TransformBlock(tmp, 0, tmp.Length, tmp, 0);

                        tmp.AsSpan(0, length).CopyTo(output.AsSpan(outputOffset));
                    }
                    finally
                    {
                        // The padded copy holds the result too: the plaintext, when decrypting.
                        tmp.AsSpan().Clear();
                    }
                }
                else
                {
                    bytesWritten = transform.TransformBlock(input, offset, length, output, outputOffset);
                }

                bytesWritten -= paddingLength;

                Debug.Assert(bytesWritten == length);

                return output;
            }

            public override int EncryptBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
            {
                throw new NotImplementedException($"Invalid usage of {nameof(EncryptBlock)}.");
            }

            public override int DecryptBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
            {
                throw new NotImplementedException($"Invalid usage of {nameof(DecryptBlock)}.");
            }

            public void Dispose()
            {
                _aes.Dispose();
                _encryptor.Dispose();
                _decryptor.Dispose();
            }
        }
    }
}
