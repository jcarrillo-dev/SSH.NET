using System;
using System.Security.Cryptography;

using Renci.SshNet.Common;

namespace Renci.SshNet.Security.Cryptography.Ciphers
{
    public partial class TripleDesCipher
    {
        private sealed class BclImpl : BlockCipher, IDisposable
        {
            private readonly TripleDES _des;
            private readonly ICryptoTransform _encryptor;
            private readonly ICryptoTransform _decryptor;

            public BclImpl(
                byte[] key,
                byte[] iv,
                System.Security.Cryptography.CipherMode mode,
                PaddingMode padding)
                : base(key, 8, mode: null, padding: null)
            {
                var des = TripleDES.Create();
                des.FeedbackSize = 64; // We use CFB8
                des.Key = Key;

                // The algorithm keeps a copy of its own: no other one is left here (the IV of a key file is derived from its
                // pass phrase).
                FrameworkAlgorithm.SetIV(des, iv, 8);
                des.Mode = mode;
                des.Padding = padding;
                _des = des;
                _encryptor = _des.CreateEncryptor();
                _decryptor = _des.CreateDecryptor();
            }

            public override byte[] Encrypt(byte[] input, int offset, int length)
            {
                if (_des.Padding != PaddingMode.None)
                {
                    return _encryptor.TransformFinalBlock(input, offset, length);
                }

                var paddingLength = 0;
                if (length % BlockSize > 0)
                {
                    if (_des.Mode is System.Security.Cryptography.CipherMode.CFB or System.Security.Cryptography.CipherMode.OFB)
                    {
                        // Manually pad the input for cfb and ofb cipher mode as BCL doesn't support partial block.
                        // See https://github.com/dotnet/runtime/blob/e7d837da5b1aacd9325a8b8f2214cfaf4d3f0ff6/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/SymmetricPadding.cs#L20-L21
                        paddingLength = BlockSize - (length % BlockSize);
                        input = input.Take(offset, length);
                        length += paddingLength;
                        Array.Resize(ref input, length);
                        offset = 0;
                    }
                }

                // Otherwise, (the most important case) assume this instance is
                // used for one direction of an SSH connection, whereby the
                // encrypted data in all packets are considered a single data
                // stream i.e. we do not want to reset the state between calls to Encrypt.
                var output = new byte[length];
                _ = _encryptor.TransformBlock(input, offset, length, output, 0);

                if (paddingLength > 0)
                {
                    // Manually unpad the output.
                    Array.Resize(ref output, output.Length - paddingLength);
                }

                return output;
            }

            public override byte[] Decrypt(byte[] input, int offset, int length)
            {
                if (_des.Padding != PaddingMode.None)
                {
                    // If padding has been specified, call TransformFinalBlock to apply
                    // the padding and reset the state.
                    return _decryptor.TransformFinalBlock(input, offset, length);
                }

                var output = new byte[length];
                _ = Decrypt(input, offset, length, output, 0);

                return output;
            }

            // Straight into the array of the caller, which may be pinned (the readers of private keys), with no other
            // array left with the plaintext: the one that TransformFinalBlock creates with padding, the padded copy of a
            // partial block, or the array that a resize abandons.
            public override int Decrypt(byte[] input, int offset, int length, byte[] output, int outputOffset)
            {
                if (_des.Padding != PaddingMode.None)
                {
                    return DecryptPadded(input, offset, length, output, outputOffset);
                }

                if (length % BlockSize > 0 && _des.Mode is System.Security.Cryptography.CipherMode.CFB or System.Security.Cryptography.CipherMode.OFB)
                {
                    // Manually pad the input for cfb and ofb cipher mode as BCL doesn't support partial block.
                    // See https://github.com/dotnet/runtime/blob/e7d837da5b1aacd9325a8b8f2214cfaf4d3f0ff6/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/SymmetricPadding.cs#L20-L21
                    // It is decrypted in place, so the padded copy holds the plaintext until it is cleared.
                    var padded = PinnedArrayPool.Allocate(length + BlockSize - (length % BlockSize));

                    try
                    {
                        input.AsSpan(offset, length).CopyTo(padded);
                        _ = _decryptor.TransformBlock(padded, 0, padded.Length, padded, 0);
                        padded.AsSpan(0, length).CopyTo(output.AsSpan(outputOffset));
                        return length;
                    }
                    finally
                    {
                        padded.AsSpan().Clear();
                    }
                }

                // Otherwise, (the most important case) assume this instance is
                // used for one direction of an SSH connection, whereby the
                // encrypted data in all packets are considered a single data
                // stream i.e. we do not want to reset the state between calls to Encrypt.
                _ = _decryptor.TransformBlock(input, offset, length, output, outputOffset);

                return length;
            }

            // A padded decryption starts from the IV each time, as TransformFinalBlock does.
            private int DecryptPadded(byte[] input, int offset, int length, byte[] output, int outputOffset)
            {
#if NET
                return FrameworkAlgorithm.DecryptPadded(_des, input.AsSpan(offset, length), output.AsSpan(outputOffset));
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
                _des.Dispose();
                _encryptor.Dispose();
                _decryptor.Dispose();
            }
        }
    }
}
