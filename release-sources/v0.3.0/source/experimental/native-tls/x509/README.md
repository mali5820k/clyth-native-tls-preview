# Native X.509 candidate 0.3.0

This experimental module validates a TLS server certificate against an explicitly provisioned set of trust anchors. It returns an independently owned, typed public key. The native HTTP and clythp experiments can bind this module under the existing x509 module name. The qualified SDK's x509 0.2.0 package remains independently recoverable.

## Interfaces

`x509AuthenticateServer(leafDER, intermediateDERs, anchorDERs, dnsName, utc)` accepts an ASCII DNS reference identity and a trusted UTC instant formatted as YYYYMMDDhhmmssZ. The last two certificate containers are concatenations of complete DER envelopes. Only the local anchor argument confers trust. `x509AuthenticateAddress` accepts a 4-byte IPv4 or 16-byte IPv6 reference address instead of a DNS string. It checks the binary iPAddress SAN. Both return X509ServerKey with an owning byte vector and a TLS signature scheme.

`x509VerifyServerProof(key, scheme, certificateVerifyInput, signature)` requires the supplied scheme to match the authenticated key. Pass the complete TLS 1.3 server CertificateVerify context and transcript-hash framing. The module hashes the framed input with the signature scheme's hash. rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256 and ecdsa_secp384r1_sha384 are supported for TLS handshake signatures. The compatibility function x509VerifyServerPath returns only an RSA modulus and rejects an EC leaf through that interface.

## Path policy

A search can use any suitable configured CA, including a trusted non-self-signed intermediate. Peer-provided certificates never become anchors. Alternate issuers, cross-signing, peer order and superfluous intermediates are supported. Every selected link verifies the signature over the original TBSCertificate bytes. Issuer name and available key identifiers select candidates. The path enforces basic constraints, path length, key usage, server EKU, inclusive validity bounds and name restrictions. Local CA policy requires critical CA basicConstraints and keyCertSign. Trust anchor certificate validity and supported constraints apply. The anchor's self-signature does not establish trust.

Service identity uses subjectAltName. DNS comparison is ASCII case-insensitive. One full leftmost wildcard matches exactly one label. The candidate also requires a multi-label wildcard suffix. Every DNS and IP SAN on a subordinate certificate must satisfy each applicable CA's permitted and excluded subtrees, even if a different SAN matched the requested service. Wildcards intersecting an excluded DNS child are rejected. IP address masks are required to be contiguous. Optional EKU and keyUsage on an end entity restrict it whenever present. A subject with no attributes requires a critical SAN. Exact DER name equality and ASCII case/space normalization for supported X.520 attributes are implemented. Other supported UTF-8/IA5/Printable values compare by DER. Multi-valued RDNs check SET ordering.

RSA certificate signatures support PKCS#1 v1.5 and PSS with SHA-256/384/512. PSS requires the same MGF1 hash, its digest size in salt octets, and the default trailer. RSA public keys have exponent 65537 and 2048, 3072 or 4096 bits. ECDSA certificate signatures support SHA-256/384/512 with named P-256 or P-384 issuer keys. The verifier checks uncompressed SEC1 coordinates, curve membership, signature integer encoding and scalar ranges. It uses variable-time public arithmetic. All operations in this module consume public material and are unsuitable for signing or private key agreement.

Limits are 65,536 bytes per certificate, up to 16 peer intermediates within 1 MiB, 512 configured roots within 8 MiB, eight path intermediates and 256 candidate signature verifications. Uninterpretable or expired CA candidates cannot establish a path. An invalid leaf, unknown critical extension, unsupported constraint form or exhausted search rejects authentication. A malformed enclosing certificate length rejects the supplied bundle.

Explicit policy trees, non-DNS/IP name constraints, directory normalization beyond the documented subset, CT, online OCSP/CRLs, external distrust dates and issuer-specific trust purposes require separate support. The caller must preserve OS trust metadata when selecting anchors. Exporting every system certificate to a flat positive anchor set can discard restrictions. Unsupported critical extensions and certificate-policy restrictions fail closed. No general Web PKI, confidential-arithmetic or independent security-audit claim is implied.

[Certificate profile and path validation](https://www.rfc-editor.org/rfc/rfc5280) · [Service identity](https://www.rfc-editor.org/rfc/rfc9525) · [RSA certificate algorithms](https://www.rfc-editor.org/rfc/rfc4055) · [ECDSA identifiers](https://www.rfc-editor.org/rfc/rfc5758) · [TLS authentication](https://www.rfc-editor.org/rfc/rfc8446#section-4.4)

## Qualification

From the compiler checkout, use the production self-hosted compiler, OpenSSL 3.5, GNU binutils and Python 3. The tests create ephemeral local key material and remove it on exit. The allocation harness observes compiled x509 and sha256 module objects with the existing musl/mimalloc linker.

```sh
src=experimental/native-tls/x509
out=.build/x509-qualification
python3 -B "$src/tests/qualify.py" --out "$out/path"
python3 -B "$src/tests/cleanup.py" --out "$out/cleanup"
```

Seven pinned C2SP/Wycheproof files test the original DER-encoded ECDSA and RSA signature acceptance sets. The test verifies each input SHA-256 and classifies unsupported RSA exponents separately. The vector files are test inputs only.

```sh
mkdir -p "$out/vectors"
rev=c0cfeee0654850a5f407628a00381e6e685227cd
for file in ecdsa_secp256r1_sha256_test ecdsa_secp384r1_sha384_test \
    rsa_pss_2048_sha256_mgf1_32_test rsa_pss_2048_sha384_mgf1_48_test \
    rsa_signature_2048_sha256_test rsa_signature_2048_sha384_test rsa_signature_2048_sha512_test
do
    curl -fsSLo "$out/vectors/$file.json" "https://raw.githubusercontent.com/C2SP/wycheproof/$rev/testvectors_v1/$file.json"
done
python3 -B "$src/tests/wycheproof.py" --vectors "$out/vectors" --out "$out/signatures"
```

The Mbed TLS 3.6.7 source sections, pins, hashes and original license notices are identified in PROVENANCE.json and the module companion. The independent path-search policy, IP/DNS semantics, bounds and qualification harnesses are Clyth work. The upstream directory supplies source verification inputs and is omitted from sources.txt.
