# Supplemental native TLS qualification checkpoint

This archive contains experimental x86-64 Linux musl binaries from the Clyth V1.0.0-3 SDK. Extract it into a separate directory. Each executable carries its generated third-party notices. The release SDK, system trust configuration and package-manager defaults remain independently installed.

## Contents and qualification

| Directory | Compiled identity and evidence |
|---|---|
| `x25519/` | Extended RSA/ECDSA certificate authentication, X25519 agreement, AES-128-GCM and ChaCha20-Poly1305. Isolated peer, feed application, HTTP service and compiled modules. See `qualification/combined/`. |
| `x25519-p256/` | Separately compiled TLS profile with additional secp256r1 agreement, expanded key-share handling and group retries. See `qualification/all-groups/` and `qualification/p256/`. |
| `signer/` | Native blinded RSA-PSS signing service, adjacent launcher/core, and its original module closure. Its local key check uses the frozen certificate module. See `qualification/rsa/`. |
| `registry/` | Experimental native clythp HTTPS launcher and socket-aware core. This build derives from the X25519 profile and adds host trust-policy enforcement. Its TLS client module identity differs from the generic client. See `qualification/registry/`. |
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
python3 -B experimental/native-tls/registry/build.py --out "$out-registry" --combined "$out"
```

The TLS, X.509 and signer READMEs provide additional qualification commands. Reproduce the supplemental archive from the populated qualification checkpoint with `python3 -B experimental/native-tls/package.py`. This writes a versioned tarball and SHA-256 file under `dist/artifacts/optional/`. To verify a downloaded copy, check its entry in the tagged release's `SHA256SUMS`.

## Security qualification boundaries

Use the existing production transports for deployment. The native signer exceeds the production deadline for some key sizes. Certificate validation supports bounded paths, selected signature schemes, DNS/IP identity and constraints. Certificate policy trees, revocation and additional platform trust-policy forms still require qualification. Public registry observations cover the recorded endpoints, chain policies and redirect. The cryptographic control-flow and heap-erasure evidence covers selected compiled x86-64 paths. Independent implementation review, additional architectures and broader side-channel testing remain open. See each receipt for tested inputs, settings and exclusions.

## Verify the tagged binary archive

From this tag's source checkout, download the named tarball into `artifacts/v0.3.0/`. Run:

```sh
python3 tests/check.py artifacts/v0.3.0/clyth-native-tls-experimental-0.3.0-x86_64-linux-musl.tar.gz
```

This checks the original archive manifest and invokes its registry client's version command. The complete controlled cryptographic and TLS experiments have their own receipts inside the archive.

## Licensing & Implementation Provenance

| File | Description |
|---|---|
| [LICENSE](LICENSE) | MIT license covering original Clyth contributions, adaptations, and modifications. |
| [UPSTREAM_PROVENANCE.md](UPSTREAM_PROVENANCE.md) | Technical provenance, pinned upstream commits, original authors, applicable licenses, adapted components, and Clyth-specific modifications. |
| [ExternalLicenses.json](ExternalLicenses.json) | Canonical machine-readable external licensing records, including applicable license texts and copyright notices. |
| [ExternalLicenses.md](ExternalLicenses.md) | Generated human-readable representation of the external licensing records. |

Applicable upstream license terms and copyright notices remain in effect for their respective components. Retain original notices and the generated `.licenses.json` when redistributing compiled modules or applications. Run `python3 scripts/render-licenses.py --check` to verify the local inventory.
