# Supplemental native TLS qualification checkpoint

This archive contains experimental x86-64 Linux musl binaries from the Clyth qualified V1.0.0 SDK. Extract it into a separate directory. Each executable carries its generated third-party notices. The release SDK, system trust configuration and package-manager defaults remain independently installed.

## Contents and qualification

| Directory | Compiled identity and evidence |
|---|---|
| `x25519/` | Extended RSA/ECDSA certificate authentication, X25519 agreement, AES-128-GCM and ChaCha20-Poly1305. Isolated peer, feed application, HTTP service and compiled modules. See `qualification/combined/`. |
| `x25519-p256/` | Separately compiled TLS profile with additional secp256r1 agreement, expanded key-share handling and group retries. See `qualification/all-groups/` and `qualification/carried-forward/0.3.0/p256/`. |
| `signer/` | Native blinded RSA-PSS signing service, adjacent launcher/core, and its original module closure. Its local key check uses the frozen certificate module. See `qualification/rsa/`. |
| `registry/` | Experimental native clythp HTTPS launcher and socket-aware core. This build derives from the X25519/P-256 profile and adds host trust-policy enforcement, an optional policy OID and local CRL verification. Its TLS client module identity differs from the generic client. See `qualification/registry/`. |
| `source/` | Maintained candidate sources and frozen module inputs, with their original paths and notices. Reference sources under X.509 are used to establish provenance. |
| `reproduction/` | Additional AES-GCM machine-trace, allocation-failure and zero-before-free witnesses used to produce the published receipts. |

The profiles have distinct identities. The primitive receipts identify individual probe binaries, the registry receipts identify its launcher/core pair, and the HTTP receipts identify the relevant server binaries. The manifest records all included members. Comparing those hashes keeps test claims associated with the right build.

## Use and reproduction

In the extracted directory run `registry/bin/clythp --version`. Prepare a fresh platform-specific trust snapshot on a supported p11-kit host using `python3 source/experimental/native-tls/registry/system-policy.py --out /private/path/system.ctp --receipt /private/path/system.json`. Select that snapshot with `CLYTHP_NATIVE_TRUST_POLICY=/private/path/system.ctp`. Refresh it when the system policy changes. The archive contains no trust snapshot or signing credentials. The RSA signer expects a private PKCS#1 DER file, a DER leaf certificate, and a matching DNS name. Keep the file owner-only. See `source/experimental/native-tls/rsa/README.md`.

For source reproduction use the qualified compiler source distribution with its selected SDK available at `dist/clythc`. Overlay the supplied source subtree at the same repository-relative paths. Run the following from that root.

```sh
out="$PWD/.build/native-tls-review"
python3 -B experimental/native-tls/protocol/build.py --out "$out" \
  --x509-source experimental/native-tls/x509 \
  --certificate-patch experimental/native-tls/protocol/pki/authenticate.patch
python3 -B experimental/native-tls/protocol/build.py --out "$out-p256" \
  --x509-source experimental/native-tls/x509 \
  --certificate-patch experimental/native-tls/protocol/pki/authenticate.patch --p256
python3 -B experimental/native-tls/registry/build.py --out "$out-registry" --combined "$out-p256"
```

The TLS, X.509 and signer READMEs provide additional qualification commands. Reproduce the supplemental archive from the populated qualification checkpoint with `python3 -B experimental/native-tls/package.py`. This writes a versioned tarball and SHA-256 file under `dist/artifacts/optional/`. To verify a downloaded copy, run `sha256sum -c clyth-native-tls-experimental-0.4.0-x86_64-linux-musl.tar.gz.sha256` beside the archive.

## Security qualification boundaries

The supported release transports remain available. The native signer met the two-second watchdog in nine single-worker trials at 2048, 3072 and 4096 bits on the recorded x86-64 host. New PKIX evidence is in `qualification/pkix/`. It covers constrained paths, concrete requested-policy evaluation and offline, dated, issuer-authenticated direct CRLs. The verifier does not automatically fetch revocation data. The full directory lists unsupported policy and CRL forms, compatible signature algorithms and test limits. The ordinary public-connection run uses the named system trust snapshot. It does not demonstrate universal Web PKI compatibility. Selected compiled arithmetic paths and bytewise heap-erasure checks require independent review across architectures and side-channel environments.

The AES and P-256 module bytes and their notices match the prior preview. Their original qualification dates and receipts are preserved under `qualification/carried-forward/0.3.0/`. All other receipt paths refer to the current campaign. The separately recorded release-SDK trust control exercises the shipped OpenSSL transport. The `reproduction/signer-inputs/` directory contains the source interface of each exact frozen dependency used by the private signer and its generated notices.

## Verify the companion distribution

This independent x86-64 Linux musl supplement is distributed as a binary archive with matched source and original notices. Its own version is 0.4.0. Download the named asset from the [package release](https://github.com/mali5820k/clyth-native-tls-preview/releases/tag/v0.4.0), then check it against this checkout before using its tools.

```sh
python3 tests/check.py /path/to/clyth-native-tls-experimental-0.4.0-x86_64-linux-musl.tar.gz
```

The check hashes the archive before inspecting its contents, verifies every manifest member by digest, and runs the packaged experimental registry client version command. It does not install a trust policy or make an HTTPS request.

## Licensing & Implementation Provenance

| File | Description |
|---|---|
| [LICENSE](LICENSE) | MIT license covering original Clyth contributions, adaptations, and modifications. |
| [UPSTREAM_PROVENANCE.md](UPSTREAM_PROVENANCE.md) | Technical provenance, pinned upstream commits, original authors, applicable licenses, adapted components, and Clyth-specific modifications. |
| [ExternalLicenses.json](ExternalLicenses.json) | Canonical machine-readable external licensing records, including applicable license texts and copyright notices. |
| [ExternalLicenses.md](ExternalLicenses.md) | Generated human-readable representation of the external licensing records. |

Applicable upstream license terms and copyright notices remain in effect for their respective components. Retain original notices and the generated `.licenses.json` when redistributing compiled modules or applications. Run `python3 scripts/render-licenses.py --check` to verify the local inventory.


### Upstream Acknowledgment & Maintenance Responsibility

Clyth gratefully acknowledges the original developers, maintainers, and contributors whose open-source implementations have contributed to the development of its compiler, standard library, and package ecosystem.

Where an upstream implementation has been ported, translated, or adapted into Clyth, the resulting implementation is independently developed and maintained by the Clyth project. These adaptations are not official upstream releases and do not imply endorsement, affiliation, or maintenance responsibility on the part of the original developers.

Bug reports, feature requests, performance concerns, and support requests specific to Clyth implementations should be directed to the respective Clyth repository rather than to the original upstream maintainers.

All applicable upstream copyrights, licensing terms, and implementation provenance are preserved and acknowledged.
