# Native RSA signer research

The private exponent and modular inverse use the non-CRT branch of Mbed TLS 3.6.7 at commit `068ff080b369adfac81509f9b57b2afabaf82dc5`. The Mbed TLS Contributors hold copyright. Clyth uses the Apache-2.0 option of the upstream dual grant. Original notices and full terms are in LICENSE.mbedtls and the corresponding Clyth source companions.

| Source | Implementation lineage |
|---|---|
| limbs.clyth | Mbed TLS bignum_core.c, multiply-add with carry, Montgomery multiplication with conditional reduction, fixed-window private exponentiation, power-table precomputation and constant-time full-table lookup (four bits per window), and mbedtls_mpi_core_gcd_modinv_odd. Fixed-extent SecretBytes workspaces, little-endian 32-bit limb operations and the public e=65537 schedule are Clyth adaptations. |
| sign.clyth | Mbed TLS rsa.c, non-CRT rsa_gen_rand_with_inverse, rsa_prepare_blinding, rsa_private, rsa_unblind, mgf_mask and rsa_rsassa_pss_sign_no_mode_check. This port regenerates the base/inverse for each operation and implements the fixed TLS 1.3 SHA-256 profile. It verifies the blinded result before unblinding and invokes a second full signature verification before publication. |
| key.clyth | Original Clyth strict two-prime PKCS#1 DER import, private key consistency checks and fixed-width remainder. |
| osabi, service, tests | Original Clyth project code. The Linux supervisor reuses the project's existing signer pipe, process and subreaper conventions. Its descriptor adapter supplies only private-key I/O, process protections, UTC and deadlines. Test-only references are OpenSSL, Python integer arithmetic and QEMU. |

The application calls the public-key verification and SHA-256 modules with their existing Mbed TLS notices. All original Clyth portions are MIT licensed. Production registry transport, the existing HTTP engine and the frozen signer remain independent.

[Upstream RSA source](https://github.com/Mbed-TLS/mbedtls/blob/068ff080b369adfac81509f9b57b2afabaf82dc5/library/rsa.c) · [Upstream bignum source](https://github.com/Mbed-TLS/mbedtls/blob/068ff080b369adfac81509f9b57b2afabaf82dc5/library/bignum_core.c) · [License](https://github.com/Mbed-TLS/mbedtls/blob/068ff080b369adfac81509f9b57b2afabaf82dc5/LICENSE)
