# Native P-256 key exchange

The experimental p256 module performs secp256r1 ECDH for TLS 1.3. Public keys use the 65-byte uncompressed SEC1 representation. The 32-byte big-endian shared x-coordinate retains leading zeroes. The caller owns the private scalar and shared secret in fixed-size SecretBytes. Releasing these owners erases their backing. Each computation checks the private scalar range, both coordinate ranges and the curve equation. P-256 has cofactor one. Rejection sampling obtains private scalars directly from the SDK entropy interface.

The native Clyth field and Jacobian routines adapt Thomas Pornin’s MIT-licensed BearSSL 0.6. The Montgomery product comes from src/int/i31_montmul.c. The point-double, point-add and fixed two-bit multiplication schedules come from src/ec/ec_prime_i31.c. Clyth uses nine 31-bit limbs in an erased register arena, performs uncompressed TLS point validation, and uses the published p−2 exponent for field inversion. The production compiler builds the code against its existing musl/mimalloc runtime. Module and application notice companions include the original copyright and permission text. The source archive SHA-256 is 6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14. [BearSSL 0.6](https://bearssl.org/bearssl-0.6.tar.gz)

## Interface

- `p256Generate()` returns an owned 32-byte SecretBytes scalar.
- `p256Public(scalar)` borrows the scalar and returns the public point in a Vector<uint8>.
- `p256Shared(scalar, peer)` borrows both inputs and returns the independently owned 32-byte SecretBytes output.

## Qualification

The tests use the RFC 5903 section 8.1 example, deterministic public test scalars, OpenSSL 3 and the content-pinned Wycheproof P-256 ECDH corpus. The public-reference executable checks both public key generation and ECDH. The QEMU gate compares x86-64 taken-block sequences across five scalar fixtures in the ladder and five sets of representative arithmetic operands. The allocation-injection gate tests every observed allocation ordinal in a generated-ephemeral lifecycle, requires erasure at disposal, and injects unavailable and out-of-range entropy. Machine traces, wipes and differential checks cover these measured paths. Data-address, microarchitectural, other-platform and independent security review remain open. Keep the primitive experimental.

```sh
out=.build/release-checkpoints/final-native-tls/p256
experimental/native-tls/p256/build.sh dist/clythc "$out"
python3 -B experimental/native-tls/p256/tests/qualify.py --build "$out"
python3 -B experimental/native-tls/p256/tests/safety.py --compiler dist/clythc --build "$out"
rev=c0cfeee0654850a5f407628a00381e6e685227cd
file=ecdh_secp256r1_ecpoint_test.json
curl -fsSLo "$out/$file" "https://raw.githubusercontent.com/C2SP/wycheproof/$rev/testvectors_v1/$file"
python3 -B experimental/native-tls/p256/tests/wycheproof.py --build "$out" --vectors "$out/$file"
```

The corpus is an independent test-only reference. For its one acceptable compressed-point fixture, the TLS profile requires rejection. [Wycheproof public test vectors](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1) · [TLS 1.3 key share encoding](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8.2)
