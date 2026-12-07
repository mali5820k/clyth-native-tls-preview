# Experimental native TLS RSA signer

The Clyth signing module implements the RSA-PSS SHA-256 TLS 1.3 server CertificateVerify operation with e=65537 and 2048-, 3072- or 4096-bit two-prime PKCS#1 DER private keys. The signer compares the certificate public modulus and validates the DNS name, UTC validity interval and server key use on startup. Each signature rechecks certificate validity and independently verifies the finalized randomized signature before returning it. The private descriptor must be a regular non-symlink file owned by the service user with no group or other permissions. Private files and intermediate limbs enter wiped SecretBytes. Keep provisioned key material in a protected directory.

This experimental module implements the non-CRT path from Mbed TLS. The existing production signer uses a much faster, independently qualified OpenSSL provider. In a short protocol check, 2048-bit signing took about 0.35 s with the native signer and 0.0004–0.0009 s with the established provider. The private test helper allows eight seconds per operation. The production two-second limit stays with the existing provider. Private signing should remain experimental pending independent cryptographic and side-channel review. The importer checks the factor product, e/d congruences, reduced exponents and CRT coefficient. It expects securely generated provisioned prime factors. It has no encrypted-key or HSM reader.

## Build and qualify

Supply paths to the production compiler, and to the qualified sha256, tlskeys and x509 .cmod files. The compiler builds all Clyth code. The private static Linux helper links musl and the SDK allocator. Its small scalar ABI supplies descriptor I/O, file metadata, UTC and signal/core limits. The build checks the exact compiler-generated signatures before binding those four OS operations. The script requires GNU binutils and Python 3 at build time. Runtime signing uses no OpenSSL, compiler subprocess or Python.

```sh
bash experimental/native-tls/rsa/build.sh dist/clythc "$modules" "$out"
python3 -B experimental/native-tls/rsa/tests/qualify.py --build "$out" --receipt "$out/qualification.json"
python3 -B experimental/native-tls/rsa/tests/cleanup.py --build "$out" --compiler dist/clythc --modules "$modules" --receipt "$out/cleanup.json"
python3 -B experimental/native-tls/rsa/tests/control-flow.py --build "$out" --compiler dist/clythc --receipt "$out/machine.json"
python3 -B experimental/native-tls/rsa/tests/wire.py --signer "$out/rsa-signer" --service "$https_service" --feed "$feed" --baseline "$qualified_signer" --out "$out/interop"
```

The verification suite uses public OpenSSL known-answer inputs from the project's pinned 3.5.9 test-only source archive, ephemeral keys, the host OpenSSL command and QEMU x86-64. The wire suite additionally uses the existing HTTP/2 interoperability test helpers. The source and installed signer notice sidecars identify the Mbed TLS port. See PROVENANCE.md.

Use `rsa-signer PRIVATE.pkcs1.der LEAF.der DNS HTTPS-SERVICE LEAF.der PORT DNS ALPN [INTERMEDIATES.der]` to run the isolated experiment. The public HTTP service owns the connection, and its child signer owns the key through two private pipes. Each worker needs a separate child. Keep the launcher next to rsa-signer-core and the corresponding license companions. All tests use ephemeral or public test keys.
