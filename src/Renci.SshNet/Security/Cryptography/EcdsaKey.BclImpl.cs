#if !NET462
#nullable enable
using System;
using System.Security.Cryptography;

using Renci.SshNet.Common;

namespace Renci.SshNet.Security
{
    public partial class EcdsaKey : Key, IDisposable
    {
        private sealed class BclImpl : Impl
        {
            private readonly HashAlgorithmName _hashAlgorithmName;

            public BclImpl(string curve_oid, int cord_size, byte[] qx, byte[] qy, byte[]? privatekey)
            {
                var curve = ECCurve.CreateFromValue(curve_oid);
                var parameter = new ECParameters
                {
                    Curve = curve
                };

                parameter.Q.X = qx;
                parameter.Q.Y = qy;

                if (privatekey != null)
                {
                    // The private key without its leading zeros and padded to the size of a coordinate, in an array of
                    // this key that the garbage collector does not move (Dispose clears it): the array that was given
                    // belongs to the reader of the key file, which clears it.
                    var trimmed = privatekey.AsSpan(LeadingZeros(privatekey));
                    var d = PinnedArrayPool.Allocate(Math.Max(cord_size, trimmed.Length));
                    trimmed.CopyTo(d.AsSpan(d.Length - trimmed.Length));
                    parameter.D = d;
                    PrivateKey = d;
                }

                try
                {
                    Ecdsa = ECDsa.Create(parameter);
                }
                catch
                {
                    // An invalid key: nobody will dispose this one, and its copy of the private key is cleared here.
                    SensitiveArrays.Clear("private key", PrivateKey);
                    throw;
                }

                _hashAlgorithmName = KeyLength switch
                {
                    <= 256 => HashAlgorithmName.SHA256,
                    <= 384 => HashAlgorithmName.SHA384,
                    _ => HashAlgorithmName.SHA512,
                };
            }

            public override byte[]? PrivateKey { get; }

            public override ECDsa Ecdsa { get; }

            public override int KeyLength
            {
                get
                {
                    return Ecdsa.KeySize;
                }
            }

            public override byte[] Sign(byte[] input)
            {
                return Ecdsa.SignData(input, _hashAlgorithmName);
            }

            public override bool Verify(byte[] input, byte[] signature)
            {
                return Ecdsa.VerifyData(input, signature, _hashAlgorithmName);
            }

            public override void Export(out byte[] qx, out byte[] qy)
            {
                var parameter = Ecdsa.ExportParameters(includePrivateParameters: false);
                qx = parameter.Q.X!;
                qy = parameter.Q.Y!;
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    Ecdsa.Dispose();
                    SensitiveArrays.Clear("private key", PrivateKey);
                }
            }

            private static int LeadingZeros(byte[] value)
            {
                for (var i = 0; i < value.Length; i++)
                {
                    if (value[i] != 0)
                    {
                        return i;
                    }
                }

                // All zeros are kept as they are, as TrimLeadingZeros does.
                return 0;
            }
        }
    }
}
#endif
