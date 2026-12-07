# clythp native HTTPS qualification

This directory builds an experimental package client with the selected production Clyth compiler. The normal resolver, redirect limits, HTTP parser, archive checks, locking and package transaction still run. Each HTTPS origin gets a new authenticated Clyth TLS channel. The musl process supplies DNS, TCP, private IPC, the clock and trusted local file access. The selected public SDK continues to use its existing OpenSSL transport.

## Reproduce the recorded candidate

Start in the compiler repository on Linux x86-64. The production SDK, its Zig/musl tools and Python 3 are required for building. The checkpoint contains the pinned six imported Clyth modules, their licenses and unmodified TLS client sources under `sealed-input/`; the TLS implementation and module build sources are also preserved by the enclosing release checkpoint. The independent test peers use OpenSSL. Host-policy extraction requires p11-kit and the administrator's current trust database. Public checks require direct outbound TCP/443 and DNS.

```bash
r=experimental/native-tls/registry
d=.build/release-checkpoints/final-native-tls/registry
out=.build/native-registry-reproduction
mkdir -p "$out"
python3 -B "$r/build.py" --combined "$d/sealed-input" --out "$out"
python3 -B "$r/system-policy.py" --out "$out/system.ctp" --receipt "$out/system-policy.json"
python3 -B "$r/policy-check.py" --cli "$out/pkg/bin/clythp" --out "$out/policy-check.json"
python3 -B "$r/local-registry.py" --cli "$out/pkg/bin/clythp" --out "$out/local-install.json"
python3 -B "$r/policy-public.py" --cli "$out/pkg/bin/clythp" --probe "$out/probe/bin/get" --policy "$out/system.ctp" --out "$out/public.json"
```

The registry client and byte-witness utility are different self-hosted applications. Both use the same HTTPS parser, trust checks and transport. The witness saves bytes for direct comparison. The full client verifies each foreign public asset against its lock and then rejects its format. A separate local registry supplies a valid Clyth source package, verifies activation and notices across two HTTPS origins, and exercises offline installation with networking disabled. No registry or wrapper script shells out to Python, curl or OpenSSL on the candidate's network path. Run these tests without credentials.

## Provisioned trust

Set `CLYTHP_NATIVE_TRUST_POLICY` to an absolute local CTP1 file. Alternatively, `CLYTHP_NATIVE_CA_DER` selects explicitly provisioned concatenated DER trust anchors for a private PKI. Supplying both settings is an error. The TLS peer cannot supply trust configuration.

The Fedora extraction tested here enumerates TLS server-purpose anchors, incorporates NSS server distrust-after dates and excludes keys which the platform only authorizes for other purposes. The certified key's SHA-256 identity covers the BIT STRING bytes, allowing the same key to be recognized across cross-signatures. The rules apply to the leaf, candidate issuers and local roots. A cutoff accepts a server certificate issued on or before the cutoff. Platform blocklists, unknown policy object classes, extra external certificate constraint extensions and unsupported trust modes cause this converter to refuse the snapshot. The bounded format supports explicit key denials; direct and cross-signed tests cover those denials and both sides of date cutoffs. Extending policy import to other stores requires qualification against those stores. The converter's conservative key exclusions can reject additional paths.

Refresh snapshots after trust database changes. Installation is atomic and the experimental client opens the selected trust configuration for each new origin. The format does not establish snapshot freshness, policy signature verification or dynamic revocation checking. A static set of roots does not substitute for a current platform policy. [p11-kit trust tooling](https://p11-glue.github.io/p11-glue/p11-kit/manual/trust.html) · [Mozilla CA trust changes](https://wiki.mozilla.org/CA/Additional_Trust_Changes)

The source adapter used by the selected release loads its TLS-purpose PEM using OpenSSL. On the qualification machine the adapter opened `/etc/ssl/certs/ca-certificates.crt`, which resolves to the extracted TLS PEM. Its traced file opens did not include p11-kit or a trust-auxiliary bundle. The purpose filter is already reflected in that PEM; the separate NSS issuance cutoffs are absent from its certificate bytes.

## Evidence and qualification boundary

The checkpoint's `policy-public.json` records both public asset hashes and sizes, HTTP redirect origins, the exact application identities, and the SHA-256 of the local trust snapshot. It omits temporary signed CDN URLs. `policy-check.json` records twelve direct and cross-signed tests. `final-local-install.json` records the package installation and negative tests. `shipped-trust.json` records the file-open trace of the unmodified release client separately. Intermediate diagnostic receipts identify earlier candidates by their own hashes.

This transport exercises HTTP/1.1 over TLS 1.3, a 30-second socket deadline, bounded input and a fresh authentication per redirect. DNS uses the system resolver and can block according to its own timeout. The tests exercised this Linux configuration and specified endpoints. They do not qualify every operating-system PKI policy, every public origin, every certificate profile, or resistance to cryptographic side channels. Retain the qualified release transport while independent review and wider qualification remain outstanding.

The registry adapter, policy converter, Clyth channel and tests are original MIT-licensed Clyth project contributions. They reuse the existing native TLS and cryptographic modules with their own notices and retained derivations. The Python/OpenSSL and GDB tools are test and provisioning dependencies. Standard PKCS #11 and NSS policy terminology describes the host interoperability contract.

### Requiring a certificate policy or offline revocation status

The 0.4 preview also accepts an operator-provisioned CTP2 file. This envelope contains the complete CTP1 snapshot, a concrete policy OID in lowercase hexadecimal DER content bytes, a sequence of direct DER CRLs, or both constraints. The same connection must satisfy the underlying key exclusions and every selected constraint. A configured CRL set must authenticate the status of every non-anchor certificate on the selected path. The administrator supplies current directly issued lists and refreshes them before expiry. The client never follows CRL distribution URLs.

For example, policy 1.2.3.4 has DER content bytes 2a0304. Run the converter on a host with a supported p11-kit policy store, supplying one complete direct DER CRL per issuing CA.

```sh
python3 -B experimental/native-tls/registry/system-policy.py \
  --crl root-ca.crl.der --crl intermediate-ca.crl.der --require-policy-oid-hex 2a0304 \
  --out registry.ctp --receipt registry-policy.json
CLYTHP_NATIVE_TRUST_POLICY="$PWD/registry.ctp" "$candidate/bin/clythp" --registry "$index" search
```

Run `path-policy-check.py --cli PATH --out receipt.json` against the built preview. It captures accepted HTTP requests and verifies zero application requests on rejection, including wrong policy, revoked leaf, invalid CRL signature and excluded anchor.
