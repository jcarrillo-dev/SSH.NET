#nullable enable
using System;
using System.Formats.Asn1;
using System.Globalization;
using System.Numerics;

using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Pkcs;

using Renci.SshNet.Common;
using Renci.SshNet.Security;

namespace Renci.SshNet
{
    public partial class PrivateKeyFile
    {
        private sealed class PKCS8 : IPrivateKeyParser
        {
            private readonly bool _encrypted;
            private readonly byte[] _data;
            private readonly byte[]? _passPhrase;
            private readonly SensitiveArrays _sensitive;

            /// <param name="encrypted">Whether the key is encrypted.</param>
            /// <param name="data">The decoded key file.</param>
            /// <param name="passPhrase">The pass phrase in UTF-8, or <see langword="null"/>.</param>
            /// <param name="sensitive">Where the arrays with key material are created or added, to be cleared.</param>
            public PKCS8(bool encrypted, byte[] data, byte[]? passPhrase, SensitiveArrays sensitive)
            {
                _encrypted = encrypted;
                _data = data;
                _passPhrase = passPhrase;
                _sensitive = sensitive;
            }

            /// <summary>
            /// Parses an OpenSSL PKCS#8 key file according to RFC5208:
            /// <see href="https://www.rfc-editor.org/rfc/rfc5208#section-5"/>.
            /// </summary>
            /// <exception cref="SshException">Algorithm not supported.</exception>
            public Key Parse()
            {
                PrivateKeyInfo privateKeyInfo;
                if (_encrypted)
                {
                    // As the other formats: who reads the file can tell that it needs a pass phrase from any other failure.
                    if (_passPhrase is null || _passPhrase.Length == 0)
                    {
                        throw new SshPassPhraseNullOrEmptyException("Private key is encrypted but passphrase is empty.");
                    }

                    var encryptedPrivateKeyInfo = EncryptedPrivateKeyInfo.GetInstance(_data);

                    // BouncyCastle takes the pass phrase as characters, and what it derives and decrypts stays in its
                    // own objects, out of reach.
                    privateKeyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(PassPhraseChars(), encryptedPrivateKeyInfo);
                }
                else
                {
                    privateKeyInfo = PrivateKeyInfo.GetInstance(_data);
                }

                var algorithmOid = privateKeyInfo.PrivateKeyAlgorithm.Algorithm;
                var key = _sensitive.Add("private", privateKeyInfo.PrivateKey.GetOctets());
                if (algorithmOid.Equals(PkcsObjectIdentifiers.RsaEncryption))
                {
                    return new RsaKey(key);
                }

                if (algorithmOid.Equals(X9ObjectIdentifiers.IdECPublicKey))
                {
                    var parameters = privateKeyInfo.PrivateKeyAlgorithm.Parameters.GetDerEncoded();
                    var parametersReader = new AsnReader(parameters, AsnEncodingRules.DER);
                    var curve = parametersReader.ReadObjectIdentifier();
                    parametersReader.ThrowIfNotEmpty();

                    var privateKeyReader = new AsnReader(key, AsnEncodingRules.DER);
                    var sequenceReader = privateKeyReader.ReadSequence();
                    privateKeyReader.ThrowIfNotEmpty();

                    var version = sequenceReader.ReadInteger();
                    if (version != BigInteger.One)
                    {
                        throw new NotSupportedException(string.Format(CultureInfo.CurrentCulture, "EC version '{0}' is not supported.", version));
                    }

                    // Without a copy: DER keeps it in one piece.
                    if (!sequenceReader.TryReadPrimitiveOctetString(out var privatekey))
                    {
                        throw new SshException("The private key of the ECDSA key is not a primitive octet string.");
                    }

                    var publicKeyReader = sequenceReader.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
                    var publickey = publicKeyReader.ReadBitString(out _);
                    publicKeyReader.ThrowIfNotEmpty();

                    sequenceReader.ThrowIfNotEmpty();

                    return new EcdsaKey(curve, publickey, _sensitive.Copy("private scalar", TrimLeadingZeros(privatekey.Span)));
                }

                if (algorithmOid.Equals(EdECObjectIdentifiers.id_Ed25519))
                {
                    return new ED25519Key(key);
                }

                throw new SshException(string.Format(CultureInfo.InvariantCulture, "Private key algorithm \"{0}\" is not supported.", algorithmOid));
            }

            // The characters of the pass phrase (as string.ToCharArray gave them), in an array that is cleared.
            private char[]? PassPhraseChars()
            {
                if (_passPhrase is null)
                {
                    return null;
                }

                var chars = _sensitive.AllocateChars("passphrase", System.Text.Encoding.UTF8.GetCharCount(_passPhrase));
                _ = System.Text.Encoding.UTF8.GetChars(_passPhrase, 0, _passPhrase.Length, chars, 0);
                return chars;
            }
        }
    }
}
