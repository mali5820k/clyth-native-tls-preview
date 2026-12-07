# Implementation provenance

clyth-native-tls-experimental-0.4.0-x86_64-linux-musl.

Original Clyth adaptation, integration and release work is MIT licensed. Pre-existing notices in the independently sealed source and compiled-input snapshots retain their original dates. Source integrity is checked against the original manifest, including separate historical release snapshots.

## bearssl-ct-aes-sbox

Experimental native Clyth adaptation with the upstream attribution of this tagged preview.

License `MIT`. 2016 Thomas Pornin <pornin@bolet.org>

Upstream revision: `0.6`.

Git commit `8ef7680081c61b486622f2d983c0d3d21e83caad`.

Upstream annotated v0.6 resolves to this commit. Source and original license were checked against the official distribution.

- `Official bearssl-0.6.tar.gz` — SHA-256 `6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14`.
- `src/symcipher/aes_ct.c` — SHA-256 `673c1c82e9a62ba349b806674249b62ed3116482f06f433f6ce71decd9413f0c`.

[Revision or distribution evidence](https://www.bearssl.org/gitweb/?p=BearSSL;a=commit;h=v0.6)

- br_aes_ct_bitslice_Sbox: Boyar–Peralta circuit and bit numbering, translated to four parallel Clyth byte lanes.
- Shipped output notices cover registry/libexec/clythp-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod.

Files include `source/experimental/native-tls/record/sources.txt.licenses.json`.

[Upstream source](https://bearssl.org/bearssl-0.6.tar.gz)

## bearssl-i31-p256-ecdh

Experimental native Clyth adaptation with the upstream attribution of this tagged preview.

License `MIT`. 2016 Thomas Pornin <pornin@bolet.org>

Upstream revision: `0.6`.

Git commit `8ef7680081c61b486622f2d983c0d3d21e83caad`.

Upstream annotated v0.6 resolves to this commit. Source and original license were checked against the official distribution.

- `Official bearssl-0.6.tar.gz` — SHA-256 `6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14`.
- `src/int/i31_montmul.c` — SHA-256 `c2a8a366679fc13ce77e207f11f627d3f1e6cae2b57610215774eb5c5058064e`.
- `src/ec/ec_prime_i31.c` — SHA-256 `2fbdc4b6c97efee814e22e35e881b84ebc7b43f91f06d08425072b69f1f38032`.

[Revision or distribution evidence](https://www.bearssl.org/gitweb/?p=BearSSL;a=commit;h=v0.6)

- src/int/i31_montmul.c br_i31_montymul adapted to a nine-limb field in field.clyth.
- src/ec/ec_prime_i31.c code_double, code_add and point_mul adapted in jacobian.clyth and ecdh.clyth; Montgomery representation and point validation specialized for P-256.
- Original Clyth work includes SecretBytes storage, field register allocation, key generation, TLS encodings and the test harness.
- Shipped output notices cover registry/libexec/clythp-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/p256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlsserver.cmod.

Files include `source/experimental/native-tls/p256/sources.txt.licenses.json`.

[Upstream source](https://bearssl.org/bearssl-0.6.tar.gz)

## cc

Component in the compiled application/module redistribution notices.

License `MIT`. Jackson L. Allan, copyright (c) 2022–2025 (LICENSE); 2022–2024 (cc.h)

Upstream revision: `2d62942eb2369b5387e0c4f2aa06f052004d16e0`.

Git commit `2d62942eb2369b5387e0c4f2aa06f052004d16e0`.

Pinned upstream source revision from the qualified component registry.

- `third-party/cc/cc.h` — SHA-256 `1d0c52723e4be80c1e0a53cb531ade2d6a8fa06d1549b4b3ccd52dda89059e49`.

[Revision or distribution evidence](https://github.com/JacksonAllan/CC/tree/2d62942eb2369b5387e0c4f2aa06f052004d16e0)

- stdlib/collections/buckets.clyth — ['keyWidth', 'valueWidth', 'keyOffset', 'width', 'dropRow'] — Key/value bucket layout and row operations, including the zero-width mapped component of Set. The production probe policy derives from Boost.Unordered. — https://github.com/JacksonAllan/CC/blob/2d62942eb2369b5387e0c4f2aa06f052004d16e0/cc.h.
- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/JacksonAllan/CC/tree/2d62942eb2369b5387e0c4f2aa06f052004d16e0)

## cifra-gf128

Experimental native Clyth adaptation with the upstream attribution of this tagged preview.

License `CC0-1.0`. 2014 Joseph Birr-Pixton <jpixton@gmail.com>

Upstream revision: `H2O source snapshot 8c95f0682c3ff573c8ab6451ed3587b82eb15a4d`.

Git commit `8c95f0682c3ff573c8ab6451ed3587b82eb15a4d`.

Exact Cifra code from the pinned H2O/picotls distribution. The recorded commit identifies the enclosing H2O tree.

- `h2o-8c95f0682c3ff573c8ab6451ed3587b82eb15a4d/deps/picotls/deps/cifra/src/gf128.c` — SHA-256 `5c118ca34b0e609de431ec902fdbf45e6f73a2041b6e1cf91eb6f85d37cb4adb`.
- `h2o-8c95f0682c3ff573c8ab6451ed3587b82eb15a4d.tar.gz` — SHA-256 `2a30ed60b7d1a32572da188eef11570c7e402383ae2969fd9bec5ccb5aee4c4c`.

[Revision or distribution evidence](https://github.com/h2o/h2o/tree/8c95f0682c3ff573c8ab6451ed3587b82eb15a4d/deps/picotls/deps/cifra)

- cf_gf128_mul and cf_gf128_double_le adapted to two unsigned 64-bit words and masked polynomial reduction.
- Shipped output notices cover registry/libexec/clythp-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod.

Files include `source/experimental/native-tls/record/sources.txt.licenses.json`.

[Upstream source](https://github.com/h2o/h2o/blob/8c95f0682c3ff573c8ab6451ed3587b82eb15a4d/deps/picotls/deps/cifra/src/gf128.c)

## h2o

Component in the compiled application/module redistribution notices.

License `MIT`. DeNA Co., Ltd.; Kazuho Oku; Fastly, Inc.; Tatsuhiro Tsujikawa and nghttp2 contributors; individual holders and years in the component notices.

Upstream revision: `8c95f0682c3ff573c8ab6451ed3587b82eb15a4d`.

Git commit `8c95f0682c3ff573c8ab6451ed3587b82eb15a4d`.

Pinned upstream source revision from the qualified component registry.

- `third-party/h2o-bench/h2o-8c95f0682c3ff573c8ab6451ed3587b82eb15a4d.tar.gz` — SHA-256 `2a30ed60b7d1a32572da188eef11570c7e402383ae2969fd9bec5ccb5aee4c4c`.

[Revision or distribution evidence](https://github.com/h2o/h2o/tree/8c95f0682c3ff573c8ab6451ed3587b82eb15a4d)

- Shipped output notices cover x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519/bin/feed, x25519/bin/https-service.

[Upstream source](https://github.com/h2o/h2o)

## mbedtls-hkdf

Component in the compiled application/module redistribution notices.

License `Apache-2.0`. The Mbed TLS Contributors

Upstream revision: `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Git commit `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Pinned upstream source revision from the qualified component registry.

- `ecosystem/upstream/mbedtls/library/hkdf.c` — SHA-256 `c23ddf951e5037cf279a8974a6b228711ecdc0e7ada33b0eb3937f540079391c`.

[Revision or distribution evidence](https://github.com/Mbed-TLS/mbedtls/blob/068ff080b369adfac81509f9b57b2afabaf82dc5/library/hkdf.c)

- Shipped output notices cover registry/libexec/clythp-core, signer/modules/rsasecret.cmod, signer/modules/tlskeys.cmod, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod.

[Upstream source](https://github.com/Mbed-TLS/mbedtls)

## mbedtls-pkix-public-sha2-ec

Experimental native Clyth adaptation with the upstream attribution of this tagged preview.

License `Apache-2.0`. The Mbed TLS Contributors

Upstream revision: `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Git commit `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Pinned upstream source revision from the qualified component registry.

- `experimental/native-tls/x509/upstream/ecdsa.c` — SHA-256 `9c02115727714c0d6fff5cc47ca01c5f375b0e8eda54f935b0c16d23e45b0325`.

[Revision or distribution evidence](https://github.com/Mbed-TLS/mbedtls/tree/068ff080b369adfac81509f9b57b2afabaf82dc5)

- library/sha512.c: SHA-384/SHA-512 initialization, round constants, portable compression, big-endian final blocks.
- library/ecp_curves.c: NIST P-256 and P-384 p, n, b and generator point tables.
- library/ecp.c: a=-3 Jacobian doubling and mixed affine-Jacobian addition including exceptional public cases.
- library/ecdsa.c: mbedtls_ecdsa_verify_restartable public scalar checks, truncation, inverse, linear combination and final coordinate verification.
- Shipped output notices cover registry/libexec/clythp-core, signer/modules/rsasecret.cmod, signer/modules/x509.cmod, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x509.cmod.

Files include `source/experimental/native-tls/x509/sources.txt.licenses.json`.

[Upstream source](https://github.com/Mbed-TLS/mbedtls/tree/068ff080b369adfac81509f9b57b2afabaf82dc5)

## mbedtls-rsa-private-profile

Experimental native Clyth adaptation with the upstream attribution of this tagged preview.

License `Apache-2.0`. The Mbed TLS Contributors

Upstream revision: `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Git commit `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Pinned upstream source revision from the qualified component registry.

- `ecosystem/upstream/mbedtls/library/bignum_core.c` — SHA-256 `0881aacce52499184aa33641c24ca6075bf533b31f61c5358923a655490bcfa6`.

[Revision or distribution evidence](https://github.com/Mbed-TLS/mbedtls/tree/068ff080b369adfac81509f9b57b2afabaf82dc5)

- library/bignum_core.c: mbedtls_mpi_core_mla, montmul, exp_mod_precompute_window, exp_mod fixed four-bit window, ct_uint_table_lookup with masked full-table traversal, gcd_modinv_odd; private fixed-width limb workspaces in limbs.clyth.
- library/rsa.c: rsa_gen_rand_with_inverse, rsa_prepare_blinding, rsa_unblind, mbedtls_rsa_private MBEDTLS_RSA_NO_CRT, mgf_mask and rsa_rsassa_pss_sign_no_mode_check in sign.clyth.
- Shipped output notices cover signer/modules/rsasecret.cmod, signer/rsa-signer-core.

Files include `source/experimental/native-tls/rsa/sources.txt.licenses.json`.

[Upstream source](https://github.com/Mbed-TLS/mbedtls/tree/068ff080b369adfac81509f9b57b2afabaf82dc5)

## mbedtls-sha256

Component in the compiled application/module redistribution notices.

License `Apache-2.0`. The Mbed TLS Contributors

Upstream revision: `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Git commit `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Pinned upstream source revision from the qualified component registry.

- `ecosystem/upstream/mbedtls/library/alignment.h` — SHA-256 `e97b8844abfadc4cc2fecce5b040d58cd53f549c42712205a267e00e372efd3d`.
- `ecosystem/upstream/mbedtls/library/common.h` — SHA-256 `adfd493f8ecb11f87f7e75f270a97cbd05d1902345ef32db51d39c076e4f8fde`.

[Revision or distribution evidence](https://github.com/Mbed-TLS/mbedtls/tree/068ff080b369adfac81509f9b57b2afabaf82dc5)

- library/sha256.c: mbedtls_sha256_starts and K[].
- library/sha256.c: S0, S1, S2, S3, F0, F1, R, P and portable MBEDTLS_SHA256_SMALLER rounds.
- library/sha256.c: incremental block processing and final length and padding.
- Shipped output notices cover registry/libexec/clythp-core, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/Mbed-TLS/mbedtls/tree/068ff080b369adfac81509f9b57b2afabaf82dc5)

## mbedtls-x509-profile

Experimental native Clyth adaptation with the upstream attribution of this tagged preview.

License `Apache-2.0`. The Mbed TLS Contributors

Upstream revision: `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Git commit `068ff080b369adfac81509f9b57b2afabaf82dc5`.

Pinned upstream source revision from the qualified component registry.

- `ecosystem/upstream/mbedtls/library/asn1parse.c` — SHA-256 `d7d4ab84977626f3cb741ec6d606591f1665defad6d8c17e1c957022803d3ded`.
- `ecosystem/upstream/mbedtls/library/x509_crt.c` — SHA-256 `3b484debf0811babaa87450f689e38d7ed60257193c67bbe78f2c89d4226b027`.

[Revision or distribution evidence](https://github.com/Mbed-TLS/mbedtls/tree/068ff080b369adfac81509f9b57b2afabaf82dc5)

- library/asn1parse.c: mbedtls_asn1_get_tag and mbedtls_asn1_get_len.
- library/bignum_core.c: mbedtls_mpi_core_montmul_init, mbedtls_mpi_core_montmul, multiplied limb accumulation and final reduction.
- library/rsa.c: rsa_rsassa_pkcs1_v15_encode, RSASSA v1.5 verification, mgf_mask and mbedtls_rsa_rsassa_pss_verify_ext.
- library/x509_crt.c: independent reference for X.509 basic constraints, key usage and subject alternative name handling.
- Shipped output notices cover registry/libexec/clythp-core, signer/modules/rsasecret.cmod, signer/modules/x509.cmod, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x509.cmod.

Files include `source/experimental/native-tls/x509/sources.txt.licenses.json`.

[Upstream source](https://github.com/Mbed-TLS/mbedtls/tree/068ff080b369adfac81509f9b57b2afabaf82dc5)

## mimalloc

Component in the compiled application/module redistribution notices.

License `MIT`. Microsoft Corporation, Microsoft Research and Daan Leijen. Original per-file notices retained.

Upstream revision: `v3.7.1 (1c842769cd1ef35f044f659804806505b58f0b48)`.

Git commit `1c842769cd1ef35f044f659804806505b58f0b48`.

Pinned upstream source revision from the qualified component registry.

- `third-party/mimalloc/include/mimalloc/alloc/alloc.h` — SHA-256 `d8b79f1a609190b2a4725d005099e097a7b2943084c21005161fe25b1eb17635`.
- `third-party/mimalloc/include/mimalloc/alloc/free.h` — SHA-256 `702b4f12ecd54c52d7213ee42df83fe0baab3549b4fefa704e5f37b3a636e0e2`.

[Revision or distribution evidence](https://github.com/microsoft/mimalloc/tree/1c842769cd1ef35f044f659804806505b58f0b48)

- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/microsoft/mimalloc/tree/1c842769cd1ef35f044f659804806505b58f0b48)

## monocypher-blake2b

Component in the compiled application/module redistribution notices.

License `BSD-2-Clause`. 2017-2020 Loup Vaillant

Upstream revision: `0d85f98c9d9b0227e42cf795cb527dff372b40a4`.

Git commit `0d85f98c9d9b0227e42cf795cb527dff372b40a4`.

Pinned upstream source revision from the qualified component registry.

- `ecosystem/upstream/monocypher/monocypher.c` — SHA-256 `02174117935699d418443c75a558a287deb06ef8cf7c1adced61d9047d2f323d`.
- `ecosystem/upstream/monocypher/monocypher.h` — SHA-256 `fcaf6ed771358bb4f40fba016f6518ae86ec02b1b877d2cc35ad92d3a26fd7b3`.

[Revision or distribution evidence](https://github.com/LoupVaillant/Monocypher/tree/0d85f98c9d9b0227e42cf795cb527dff372b40a4)

- blake2b_compress, unkeyed initialization and finalization.
- Shipped output notices cover registry/libexec/clythp-core.

[Upstream source](https://github.com/LoupVaillant/Monocypher/tree/0d85f98c9d9b0227e42cf795cb527dff372b40a4)

## monocypher-ietf-aead

Component in the compiled application/module redistribution notices.

License `BSD-2-Clause`. 2017-2020 Loup Vaillant

Upstream revision: `0d85f98c9d9b0227e42cf795cb527dff372b40a4`.

Git commit `0d85f98c9d9b0227e42cf795cb527dff372b40a4`.

Pinned upstream source revision from the qualified component registry.

- `ecosystem/upstream/monocypher/monocypher.c` — SHA-256 `02174117935699d418443c75a558a287deb06ef8cf7c1adced61d9047d2f323d`.
- `ecosystem/upstream/monocypher/monocypher.h` — SHA-256 `fcaf6ed771358bb4f40fba016f6518ae86ec02b1b877d2cc35ad92d3a26fd7b3`.

[Revision or distribution evidence](https://github.com/LoupVaillant/Monocypher/tree/0d85f98c9d9b0227e42cf795cb527dff372b40a4)

- QUARTERROUND and chacha20_rounds.
- crypto_chacha20_ietf and crypto_chacha20_djb block construction.
- poly_blocks, crypto_poly1305_init and crypto_poly1305_final.
- Shipped output notices cover registry/libexec/clythp-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod.

[Upstream source](https://github.com/LoupVaillant/Monocypher/tree/0d85f98c9d9b0227e42cf795cb527dff372b40a4)

## monocypher-x25519

Component in the compiled application/module redistribution notices.

License `BSD-2-Clause`. 2017-2020 Loup Vaillant Daniel J. Bernstein (SUPERCOP ref10 X25519 implementation)

Upstream revision: `0d85f98c9d9b0227e42cf795cb527dff372b40a4`.

Git commit `0d85f98c9d9b0227e42cf795cb527dff372b40a4`.

Pinned upstream source revision from the qualified component registry.

- `ecosystem/upstream/monocypher/monocypher.c` — SHA-256 `02174117935699d418443c75a558a287deb06ef8cf7c1adced61d9047d2f323d`.
- `ecosystem/upstream/monocypher/monocypher.h` — SHA-256 `fcaf6ed771358bb4f40fba016f6518ae86ec02b1b877d2cc35ad92d3a26fd7b3`.

[Revision or distribution evidence](https://github.com/LoupVaillant/Monocypher/tree/0d85f98c9d9b0227e42cf795cb527dff372b40a4)

- Shipped output notices cover registry/libexec/clythp-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod.

[Upstream source](https://github.com/LoupVaillant/Monocypher)

## musl

Component in the compiled application/module redistribution notices.

License `LicenseRef-musl-distribution`. Rich Felker et al.; see COPYRIGHT for the per-file exceptions and additional holders.

Upstream revision: `Zig 0.16.0 SDK, archive SHA256 14e4097478f6d582f5b26c884a2fb035d5fb784b27d7fcd0925efbf13941b7ac`.

SDK-packaged musl with a local bounded strnlen repair. The exact enclosing Zig SDK archive and libc source member pin the input; an independent musl commit was not recorded.

- `compiler-support/zig/x86_64-linux/zig-x86_64-linux-0.16.0.tar.xz` — SHA-256 `14e4097478f6d582f5b26c884a2fb035d5fb784b27d7fcd0925efbf13941b7ac`.
- `zig-x86_64-linux-0.16.0/lib/libc/musl/arch/aarch64/atomic_arch.h` — SHA-256 `68121d17f5d852fff33945d8bd70aef2d7c25f35d6932cd7d4ab4a9270881ca1`.

- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://musl.libc.org/)

## rapidhash

Component in the compiled application/module redistribution notices.

License `MIT`. Nicolas De Carli, copyright 2025 (LICENSE) and 2026 (header) Wang Yi, wyhash predecessor credited in the header

Upstream revision: `516ba6f041dd6cde632f163988b5938f6f8dc2f9`.

Git commit `516ba6f041dd6cde632f163988b5938f6f8dc2f9`.

Pinned upstream source revision from the qualified component registry.

- `third-party/rapidhash/rapidhash.h` — SHA-256 `67e497d9ef2aa784d3df22f70e63d7c3a45868d7e1914fc6fe95d84cb3255b0c`.

[Revision or distribution evidence](https://github.com/Nicoshev/rapidhash/tree/516ba6f041dd6cde632f163988b5938f6f8dc2f9)

- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/Nicoshev/rapidhash/tree/516ba6f041dd6cde632f163988b5938f6f8dc2f9)

## stc

Component in the compiled application/module redistribution notices.

License `MIT`. Tyge Løvset, copyright (c) 2026

Upstream revision: `7928d53440aa2df51d434d5fed8d314df1fb371f`.

Git commit `7928d53440aa2df51d434d5fed8d314df1fb371f`.

Pinned upstream source revision from the qualified component registry.

- `third-party/experimental/stc/include/stc/common.h` — SHA-256 `90bad85594b0f0e2d484fce866a7b8441c23191f52ff9b53c4cb74d4f9a5d5fb`.
- `third-party/experimental/stc/include/stc/cstr.h` — SHA-256 `39c889ee4cbd6fa4da14464f7b93d1be288ebbb07d6eed3c4ddd6348df8c0a6a`.

[Revision or distribution evidence](https://github.com/stclib/STC/tree/7928d53440aa2df51d434d5fed8d314df1fb371f)

- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/stclib/STC/tree/7928d53440aa2df51d434d5fed8d314df1fb371f)

## stringzilla

Component in the compiled application/module redistribution notices.

License `Apache-2.0`. Ash Vardanian and StringZilla contributors. See the original CITATION.cff, DOI 10.5281/zenodo.21472333.

Upstream revision: `v5.3.2 3cd0f9bcab97912dd36ca4ca4253f1f46b33ef8e`.

Git commit `3cd0f9bcab97912dd36ca4ca4253f1f46b33ef8e`.

Pinned upstream source revision from the qualified component registry.

- `experimental/byte-kernels/licenses/StringZilla-CITATION.cff` — SHA-256 `8f4b758e984f94a505667d6ae701ee65da196eec944ec05948c612815dcab254`.

[Revision or distribution evidence](https://github.com/ashvardanian/StringZilla/tree/3cd0f9bcab97912dd36ca4ca4253f1f46b33ef8e)

- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/ashvardanian/StringZilla/tree/3cd0f9bcab97912dd36ca4ca4253f1f46b33ef8e)

## tables-boost-unordered

Component in the compiled application/module redistribution notices.

License `BSL-1.0`. Copyright 2022-2025 Joaquin M Lopez Munoz. Copyright 2023 Christian Mazakas. Copyright 2024 Braden Ganetsky.

Upstream revision: `boost-1.90.0 11e05a3c4c449a46819f0030e7d105fbc154d476`.

Git commit `11e05a3c4c449a46819f0030e7d105fbc154d476`.

Pinned upstream source revision from the qualified component registry.

- `include/boost/unordered/detail/foa/core.hpp` — SHA-256 `b7cbe1da71b8879658945233faaca48935d45d07be5925f77aefe19d297b76da`.

[Revision or distribution evidence](https://github.com/boostorg/unordered/tree/11e05a3c4c449a46819f0030e7d105fbc154d476)

- stdlib/collections/buckets.clyth — ['fingerprint', 'matchWord', 'overflowMask', 'cacheGroupPosition', 'groupStart'] — 15 occupied lanes, overflow classes, replicated fingerprints, mask and cached group shift — https://github.com/boostorg/unordered/blob/11e05a3c4c449a46819f0030e7d105fbc154d476/include/boost/unordered/detail/foa/core.hpp — ['group15::reduced_hash', 'group15::match', 'group15::mark_overflow', 'group15::is_not_overflowed', 'pow2_size_policy::position'].
- stdlib/collections/buckets.clyth — ['controls', 'payloadGroup', 'payloadBytes', 'allocateBlocks'] — group-indexed 15-row payload and aligned control region; scalar coallocation follows Boost layout. Clyth separately allocates managed rows and chooses concrete widths. — https://github.com/boostorg/unordered/blob/11e05a3c4c449a46819f0030e7d105fbc154d476/include/boost/unordered/detail/foa/core.hpp — ['table_arrays::set_arrays', 'table_arrays::buffer_size'].
- stdlib/collections/buckets.clyth — ['firstCandidate', 'furtherRows', 'find', 'matches', 'applyHit'] — conditional payload prefetch, low-lane selection, retrying the mask, key check, overflow exit and quadratic continuation. The located group, lane and row feed successful lookup and replacement. — https://github.com/boostorg/unordered/blob/11e05a3c4c449a46819f0030e7d105fbc154d476/include/boost/unordered/detail/foa/core.hpp — ['table_core::find', 'pow2_quadratic_prober'].
- stdlib/collections/buckets.clyth — ['claim', 'insertMissing', 'rehashTracked'] — available-lane selection, group overflow marking and placement on growth. Clyth stages copying and reserves room before committing ownership. — https://github.com/boostorg/unordered/blob/11e05a3c4c449a46819f0030e7d105fbc154d476/include/boost/unordered/detail/foa/core.hpp — ['table_core::nosize_unchecked_emplace_at', 'pow2_quadratic_prober'].
- stdlib/collections/buckets.clyth — ['eraseDirect', 'eraseAt', 'eraseMatched'] — reuse of located row and control byte, clearing occupancy and reducing the growth limit on possible overflow. Clyth validates cleanup hooks and drops exactly one owner. — https://github.com/boostorg/unordered/blob/11e05a3c4c449a46819f0030e7d105fbc154d476/include/boost/unordered/detail/foa/core.hpp — ['table_core::erase', 'table_core::recover_slot', 'group15::maybe_caused_overflow'].
- stdlib/collections/buckets.clyth — ['stageLayout', 'cloneIntoEmpty', 'acquireChildOwners'] — preserve placement and metadata on eligible independent copies. Clyth acquires independent children and rolls back partially initialized rows. — https://github.com/boostorg/unordered/blob/11e05a3c4c449a46819f0030e7d105fbc154d476/include/boost/unordered/detail/foa/core.hpp — ['table_core::fast_copy_elements_from', 'table_core::copy_elements_array_from', 'table_core::copy_groups_array_from'].
- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/boostorg/unordered/tree/11e05a3c4c449a46819f0030e7d105fbc154d476)

## tables-unordered-dense

Component in the compiled application/module redistribution notices.

License `MIT`. Copyright (c) 2022 Martin Leitner-Ankerl <martin.ankerl@gmail.com>

Upstream revision: `v4.8.1 3234af2c03549bc85656bfd3a86993bf1cd8aef1`.

Git commit `3234af2c03549bc85656bfd3a86993bf1cd8aef1`.

Pinned upstream source revision from the qualified component registry.

- `include/ankerl/unordered_dense.h` — SHA-256 `bc1174255ec5052ec6b82d69fb8e58b4d29615306996241df33f2c4cc47465a1`.

[Revision or distribution evidence](https://github.com/martinus/unordered_dense/tree/3234af2c03549bc85656bfd3a86993bf1cd8aef1)

- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/martinus/unordered_dense/tree/3234af2c03549bc85656bfd3a86993bf1cd8aef1)

## tables-wyhash-lineage

Component in the compiled application/module redistribution notices.

License `Unlicense`. Wang Yi and wyhash contributors

Upstream revision: `Indirect through unordered_dense 3234af2c03549bc85656bfd3a86993bf1cd8aef1; upstream did not specify its original wyhash commit. Unlicense text verified at e4764a0b637d34d3421a7760affada9288b625a8.`.

Git commit `3234af2c03549bc85656bfd3a86993bf1cd8aef1`.

Commit identifies the containing unordered_dense header. Its original wyhash implementation revision was not recorded; the separately recorded Unlicense reference establishes the license text only.

- `include/ankerl/unordered_dense.h` — SHA-256 `bc1174255ec5052ec6b82d69fb8e58b4d29615306996241df33f2c4cc47465a1`.

[Revision or distribution evidence](https://github.com/martinus/unordered_dense/blob/3234af2c03549bc85656bfd3a86993bf1cd8aef1/include/ankerl/unordered_dense.h)

- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://github.com/martinus/unordered_dense/blob/3234af2c03549bc85656bfd3a86993bf1cd8aef1/include/ankerl/unordered_dense.h)

## zig

Component in the compiled application/module redistribution notices.

License `MIT`. Zig contributors

Upstream revision: `Zig 0.16.0 SDK, archive SHA256 14e4097478f6d582f5b26c884a2fb035d5fb784b27d7fcd0925efbf13941b7ac`.

Git commit `24fdd5b7a4c1c8b5deb5b56756b9dbc8e08c86a8`.

Verified upstream Zig release tag. The installation artifact is a separately hashed deterministic local SDK repack.

- `compiler-support/zig/x86_64-linux/zig-x86_64-linux-0.16.0.tar.xz` — SHA-256 `14e4097478f6d582f5b26c884a2fb035d5fb784b27d7fcd0925efbf13941b7ac`.

[Revision or distribution evidence](https://codeberg.org/api/v1/repos/ziglang/zig/git/tags/44d9672fed001115e674fd5ddb32747ef43a7af4)

- Shipped output notices cover registry/bin/clythp, registry/libexec/clythp-core, signer/modules/rsaos.cmod, signer/modules/rsasecret.cmod, signer/modules/sha256.cmod, signer/modules/tlskeys.cmod, signer/modules/x509.cmod, signer/rsa-signer, signer/rsa-signer-core, x25519-p256/bin/feed, x25519-p256/bin/https-service, x25519-p256/bin/peer, x25519-p256/modules/aesgcm.cmod, x25519-p256/modules/p256.cmod, x25519-p256/modules/sha256.cmod, x25519-p256/modules/tlsclient.cmod, x25519-p256/modules/tlsio.cmod, x25519-p256/modules/tlskeys.cmod, x25519-p256/modules/tlsrecords.cmod, x25519-p256/modules/tlsserver.cmod, x25519-p256/modules/x25519.cmod, x25519-p256/modules/x509.cmod, x25519/bin/feed, x25519/bin/https-service, x25519/bin/peer, x25519/modules/aesgcm.cmod, x25519/modules/sha256.cmod, x25519/modules/tlsclient.cmod, x25519/modules/tlsio.cmod, x25519/modules/tlskeys.cmod, x25519/modules/tlsrecords.cmod, x25519/modules/tlsserver.cmod, x25519/modules/x25519.cmod, x25519/modules/x509.cmod.

[Upstream source](https://ziglang.org/download/0.16.0/)

## Release evidence

Archive SHA-256 f49cc2979ea28c58f821cccc325b99a69c8e7a6d0f914f3faa70deb0fba7c8a6. Original input certificates, test vectors, compiler notices and binary or source reproduction materials retain their recorded ownership. The root license describes original Clyth material; each third-party notice and file-scoped license follows the corresponding component.

## Independent implementation and testing

The preview adapts BearSSL, Cifra, Mbed TLS and previously identified Monocypher arithmetic. Clyth integration, explicit certificate policy and CRL handling are independently implemented. Security and profile coverage remain experimental. OpenSSL, Go and Wycheproof provide independent testing references. The source/experimental/native-tls and reproduction trees preserve the exact test notices and source identities.

See [the license index](ExternalLicenses.md) for copyright holders, exact license texts and source references.
