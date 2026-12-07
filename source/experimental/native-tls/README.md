# Native TLS release experiment

Use the qualified V1.0.0 SDK to reproduce this experiment. The installed package manager and production signer keep their OpenSSL adapters. These supplemental modules support interoperability research on x86-64 Linux. They have not undergone an independent security review.

## Build and test

Run from the compiler source root. The protocol build retains the frozen package implementations, applies the recorded changes in an isolated directory, and uses the production self-hosted compiler.

```sh
out="$PWD/.build/native-tls-review"
python3 -B experimental/native-tls/protocol/build.py --out "$out" \
  --x509-source experimental/native-tls/x509 \
  --certificate-patch experimental/native-tls/protocol/pki/authenticate.patch
python3 -B experimental/native-tls/protocol/tests/updates.py --out "$out"
```

The record implementation supports AES-128-GCM and ChaCha20-Poly1305 with SHA-256. The client handles authenticated KeyUpdate traffic in both directions, discards tickets in its nonresuming profile and rebuilds the transcript across a cookie retry. The HTTP integration exercises a fresh authenticated connection, ALPN negotiation, the application handler and authenticated shutdown.

The certificate verifier builds bounded paths through unordered issuer and anchor pools, checks signatures, time, supported constraints, usages and service identity. RSA and ECDSA certificate signatures and TLS handshake signatures are separate checks. See x509/README.md for supported algorithms and policy limits. The command-line package transport experiment binds registry downloads and redirections to verified TLS identities and verifies the package digest before installation. See registry/ for its trust policy and transport witnesses.

The isolated native RSA-PSS signer uses blinding, obtains entropy from the OS and verifies its own signature before publishing it. The four-bit non-CRT candidate passed a two-second per-operation watchdog at 2048, 3072 and 4096 bits on the qualification host. See rsa/README.md for invocation, permissions, key format and qualifications. RSA keys, expanded symmetric keys and ECDH private scalars use explicit secret-bearing storage. Compiled control-flow checks exercise selected binaries on one architecture and do not establish universal side-channel resistance.

## Implementation lineage

Original Clyth protocol orchestration, transport policy and test tooling are MIT licensed. The AES S-box follows BearSSL 0.6 (MIT, Thomas Pornin). GHASH multiplication adapts cifra as vendored by the pinned H2O reference (CC0). X.509, SHA-2, EC public verification and RSA private arithmetic retain their Mbed TLS implementation provenance. Native P-256 ECDH separately follows BearSSL. The source-level sidecars and bundled original notices identify the precise upstream components. Test-only OpenSSL peers, Go differentials and Wycheproof vectors are independent references. Generated module and binary notice files identify incorporated components.

Run the supplemental archive builder against an existing qualified checkpoint to collect its executables, modules, sources and public qualification receipts. Keep it outside the SDK search path.
