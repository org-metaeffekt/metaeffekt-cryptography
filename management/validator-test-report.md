# Validator Test Report

Test statistics for the `ae-pattern-validator` module (Java 17, JUnit 6.1.0-M1,
Spring Boot 4.1.0-M4). Generated from the test suite against the YAML validation
registry (17 files, 580 algorithm entries + 370 composite entries, 755 unique OIDs indexed).
The composite YAMLs encode authority overlays per entry: cr-tls.yaml (NIST SP 800-52 Rev 2
+ BSI TR-02102-2 v2026-01), cr-ssh.yaml (RFC 9142/8332/8709/etc. + NIST SP 800-131A Rev 2
+ BSI TR-02102-4 v2026-01), cr-ipsec.yaml (RFC 8221/8247 + NIST SP 800-131A Rev 2 +
BSI TR-02102-3 v2026-01), cr-kerberos.yaml (RFC 3962/6649/8009/8429/4556 + NIST SP 800-57
Pt 3 + BSI TR-02102-1 v2026-01), cr-dnssec.yaml (RFC 8624/8945/8080 + NIST SP 800-57 Pt 3
+ BSI TR-02102-1 v2026-01). The status-table markdown sections in
cryptographic-tls-cipher-suites.md and cryptographic-protocol-status.md are regenerated
from these YAMLs by `scripts/generate_status_tables_from_yaml.py`.

Build: `cd ae-pattern-validator && mvn clean verify`

---

## Test Summary

| Test class | Tests | Scope |
|------------|------:|-------|
| `InstanceValidationSymmetricTest` | 101 | All 90 symmetric entries (incl. 2TDEA, RC4-HMAC-EXP, CAST3, Magma, SM1, SSF33 and the eight generic mode entries CBC, CCM, CFB, CTR, EAX, ECB, GCM, OFB) |
| `InstanceValidationHashMacTest` | 78 | All 67 hash + MAC entries (incl. HAS-160, HMAC-MD5, GMAC, GOST HMACs, GOST-28147-MAC, compact no-dash SHA/SHA3/HMACSHA alias forms) |
| `InstanceValidationAsymmetricTest` | 89 | All asymmetric families (incl. DLIES, MLS, SRTP; curve-typed ellipticCurve: redirect spellings, rule-based and non-approved curve postures, statuses without a verdict (BSI `not addressed`, `ambiguous`), Appendix H conditional curves, X25519 local names, curve compatibility, CNSA/BSI combination postures) |
| `InstanceValidationPqcTest` | 65 | All 49 PQC entries (incl. ALTEQ, AIMer, HAETAE, NewHope, SPHINCS-256, qTESLA; pre-standard Round 3 names Kyber/Dilithium/Falcon/SPHINCS+ as multi-parameter patterns) |
| `InstanceValidationKdfTest` | 33 | All 27 KDF families (incl. CatKDF, KeyCombine, SSL30-PRF, TLS10-PRF) |
| `InstanceValidationRngTest` | 36 | All 30 RNG families (incl. OS entropy APIs) |
| `TemplateValidationTest` | 33 | Templates, constraints, normalisation, choice groups, fixed identifiers, `preferredPattern`, aliases, implicit parameters |
| `CycloneDxCurveCoverageTest` | 552 | Every CycloneDX `ellipticCurves` name (229 representable of 246) resolves to a `curve/*` entry (three algorithm-named exceptions documented: SM2, Ed25519, Ed448) and validates; every upstream curve OID (92) is indexed; SECG/X9.62 redirects |
| `CycloneDxRegistryCoverageTest` | 224 | Full CycloneDX cryptography-defs.json coverage (as of upstream commit 2026-08-15) + all 36 cdx families + alternative pattern variants |
| `SpdxCoverageTest` | 170 | Full SPDX cryptographic-algorithm-list coverage (127 identifiers) |
| `CertificateAnalyserTest` | 5 | X.509 certificate analysis (RSA-2048, EC-P256) |
| `CmsAnalyserTest` | 7 | CMS/PKCS#7 SignedData + EnvelopedData analysis |
| `CBomAnalyserTest` | 8 | CycloneDX CBOM validation (6 components, compliance check) |
| `CBomGeneratorTest` | 4 | CBOM JSON generation from cert/CMS analysis |
| `ComplianceTest` | 10 | Three-valued compliance (compliant, not assessed, not compliant) of the certificate, CMS and CBOM analysers per verdict class |
| `VerdictTest` | 5 | Verdict class of every status; block without status and IANA `N` as no verdict; unknown status fails the load |
| `MainTest` | 30 | CLI integration (all modes incl. cert, cms, cbom, table/verbose) |
| `DocumentedExamplesTest` | 45 | Golden-output test of the documented CLI examples: every command of the module README against the output printed below it, every command of `management/registry-demo.md` against its stated expectation |
| `AlgorithmRegistryTest` | 29 | Registry loading (incl. the extended assessment and identity fields; the source register is not an entry file), duplicate detection, OID index (incl. list-valued `oidMap` keys and per-value `oids` lists), cross-validation, coverage |
| `CompositeValidationTest` | 11 | Composite entry loading, TLS/SSH/X.509 component resolution, authority-aware validation |
| **Total** | **1535** | |

---

## Registry Statistics

Generated from the `cr-*.yaml` files by `scripts/generate_status_tables_from_yaml.py`.

<!-- AUTOGEN:BEGIN registry-statistics -->
Algorithm files:

| Registry file | Entries | Parameters defined | Fixed identifiers | Wildcard |
|---------------|:-------:|:------------------:|:-----------------:|:--------:|
| `cr-symmetric-ciphers.yaml` | 90 | 37 | 18 | 35 |
| `cr-hash-functions.yaml` | 50 | 20 | 28 | 2 |
| `cr-macs.yaml` | 17 | 9 | 6 | 2 |
| `cr-asymmetric.yaml` | 41 | 33 | 5 | 3 |
| `cr-ecc-curves.yaml` | 202 | 4 | 198 | 0 |
| `cr-pqc.yaml` | 49 | 24 | 5 | 20 |
| `cr-kdfs.yaml` | 27 | 22 | 1 | 4 |
| `cr-rngs.yaml` | 30 | 8 | 20 | 2 |
| `cr-cdx.yaml` | 36 | 22 | 14 | 0 |
| `cr-spdx.yaml` | 38 | 8 | 30 | 0 |
| **Total** | **580** | **187** | **325** | **68** |

Composite files (378 entries, fixed composite identifiers without a `parameters` field): `cr-tls.yaml` 197,
`cr-spdm.yaml` 49, `cr-ssh.yaml` 47, `cr-ipsec.yaml` 40, `cr-dnssec.yaml` 18, `cr-kerberos.yaml` 14, `cr-x509.yaml` 13.

### Entry Validation Modes

Algorithm entries only (580):

| Mode | Count | Behaviour |
|------|:-----:|-----------|
| Parameters defined | 187 | Parameters validated against controlled vocabulary + constraints |
| Fixed identifiers (`parameters: []`) | 325 | Trailing parameters rejected (`EXTRA_SEGMENT`) |
| Wildcard (no `parameters` field) | 68 | Any trailing parameters accepted |

### Status Distribution

Entry-level NIST posture (`authorities.nist.status`) across the 580 algorithm entries. Postures on
individual parameter values (e.g. key lengths, hash functions) are not counted here.

| Status | Count | Examples |
|--------|:-----:|---------|
| `recommended` | 3 | Curve25519, Curve448, TLS13-HKDF |
| `approved` | 95 | RSAES-OAEP, KAS1, KAS2, RSASSA-PSS, RSASSA-PKCS1, ECDSA |
| `conditional` | 12 | brainpoolP256r1, brainpoolP384r1, brainpoolP512r1, secp256k1, brainpoolP224r1, brainpoolP320r1 |
| `non-approved` | 300 | DLIES, ECIES, SM2, SM9, GOSTR3410, GOSTR3410-2012 |
| `deprecated` | 22 | Ed25519, cdx:Ed25519ph, cdx:Ed25519ctx, cdx:TLS1-PRF, Edwards25519, SHA3224 |
| `disallowed` | 64 | RSAES-PKCS1, DSA, cdx:RSA-X931, brainpoolP160r1, brainpoolP192r1, brainpoolP160t1 |
| `broken` | 12 | MD5, MD4, MD2, SIKE, Rainbow, GeMSS |
| no entry-level status | 72 | cdx:PBMAC1, cdx:X3DH, cdx:J-PAKE, cdx:WOTSP, cdx:IKE_PRF_DERIVE, cdx:IKE1_PRF_DERIVE |

In addition, 94 naming-alternative entries (`cdx:`, `spdx:`, no-dash and SECG/X9.62 spellings) carry
`patternStatus: deprecated` (pattern canonicity — separate from security posture).
<!-- AUTOGEN:END registry-statistics -->

---

## SPDX Coverage (170 tests)

Tests validating all 127 algorithm identifiers from the SPDX cryptographic algorithm
list (https://github.com/spdx/cryptographic-algorithm-list). All identifiers are fully
matched — zero unmatched. Split into two test sets.

| Test set | Count | What is validated |
|----------|:-----:|-------------------|
| `directMatches` | 137 | SPDX identifiers matched to a family: canonical (90), via alias (8), via `cdx:` family (1), via `spdx:` family (38) |
| `compoundMatches` | 33 | SPDX identifiers matched via compound patterns (SHA-256, SNOW-3G, ChaCha20-Poly1305, Magma, etc.) |

### SPDX Resolution Breakdown

| Mechanism | Count | Examples |
|-----------|:-----:|---------|
| Direct canonical match | 90 | AES, MD5, ECDH, PBKDF2, Fortuna |
| Alias on canonical family | 8 | rijndael → AES, desede/tdes → 3DES, sms4 → SM4, chacha → ChaCha20, diffiehellman/dhe → FFDH, kazumi → KASUMI |
| `cdx:` family (via SPDX naming) | 1 | ecmqv → cdx:ECMQV |
| Deprecated `spdx:` family | 34 | spdx:shs, spdx:rsa, spdx:keccak, spdx:cast, spdx:gostr3412-2015, spdx:md160, spdx:tnepres, spdx:pkcs12 |
| New `spdx:` family (no canonical) | 4 | spdx:dcc, spdx:ubi, spdx:uffizi, spdx:uxn |
| Compound pattern match | 33 | SHA-256, SNOW-3G, GOSTR3410, ChaCha20-Poly1305, Magma |

---

## Appendix A: all Instance Patterns tested

Concrete algorithm strings validated in `INSTANCE` mode with an asserted registry entry, grouped by the
registry file of that entry. Generated from the test sources; includes expected-invalid cases whose entry is
still resolved. The patterns of `SpdxCoverageTest` and `CycloneDxCurveCoverageTest` are described in their own
sections and not repeated here.

<!-- AUTOGEN:BEGIN tested-instance-patterns -->
390 patterns, extracted from the test sources by `scripts/autogen_derived.py`.

### Symmetric Ciphers (108 patterns)

| Pattern | Entry |
|---------|-------|
| `128-EEA1` | `128-EEA1` |
| `128-EEA3` | `128-EEA3` |
| `128-EIA1` | `128-EIA1` |
| `128-EIA3` | `128-EIA3` |
| `2TDEA` | `2TDEA` |
| `3DES` | `3DES` |
| `3DES-TKW` | `3DES-TKW` |
| `3GPP-XOR` | `3GPP-XOR` |
| `3Way` | `3Way` |
| `AES-128-CBC` | `AES` |
| `AES-128-CBC-CS1` | `AES` |
| `AES-128-GCM` | `AES` |
| `AES-128-GMAC` | `AES` |
| `AES-256-ECB` | `AES` |
| `AES-256-GCM` | `AES` |
| `AES-256-GCM-SIV` | `AES` |
| `AES-999-GCM` | `AES` |
| `AES-FF1-10` | `AES-FF1` |
| `AES-FF3` | `AES-FF3` |
| `AES-FF3-1-10` | `AES-FF3-1` |
| `AES-KW-128` | `AES-KW` |
| `AES-KWP-128` | `AES-KWP` |
| `AES-Wrap-256` | `AES-KW` |
| `ARIA-128` | `ARIA` |
| `ARIA-128-GCM` | `ARIA` |
| `Adiantum` | `Adiantum` |
| `Ascon-AEAD128` | `Ascon-AEAD128` |
| `Blowfish` | `Blowfish` |
| `Blowfish-128` | `Blowfish` |
| `Blowfish-448-CBC` | `Blowfish` |
| `CAMELLIA-128` | `Camellia` |
| `CAMELLIA-256-CBC` | `Camellia` |
| `CAST3-CBC` | `CAST3` |
| `CAST5` | `CAST5` |
| `CAST6-128` | `CAST6` |
| `CBC` | `CBC` |
| `CCM` | `CCM` |
| `CFB` | `CFB` |
| `CMEA` | `CMEA` |
| `CTR` | `CTR` |
| `ChaCha20` | `ChaCha20` |
| `ChaCha20-Poly1305` | `ChaCha20` |
| `Cobra` | `Cobra` |
| `DES` | `DES` |
| `DES-ECB` | `DES` |
| `EAX` | `EAX` |
| `ECB` | `ECB` |
| `FCrypt` | `FCrypt` |
| `FEAL` | `FEAL` |
| `GCM` | `GCM` |
| `GEA-4` | `GEA` |
| `GOST-28147` | `GOST-28147` |
| `Grain-128` | `Grain-128` |
| `Grasshopper` | `Grasshopper` |
| `HC-128` | `HC` |
| `HC-256` | `HC` |
| `ICE` | `ICE` |
| `IDEA` | `IDEA` |
| `Juniper` | `Juniper` |
| `KASUMI` | `KASUMI` |
| `Khazad` | `Khazad` |
| `LOKI91` | `LOKI91` |
| `Lucifer` | `Lucifer` |
| `MILENAGE` | `MILENAGE` |
| `MISTY1` | `MISTY1` |
| `MULTI2` | `MULTI2` |
| `Magma-CTR` | `Magma` |
| `NOEKEON` | `NOEKEON` |
| `Nimbus` | `Nimbus` |
| `OFB` | `OFB` |
| `PANAMA` | `PANAMA` |
| `QUAD` | `QUAD` |
| `RABBIT` | `Rabbit` |
| `RC2` | `RC2` |
| `RC2-40` | `RC2` |
| `RC4` | `RC4` |
| `RC4-HMAC` | `RC4-HMAC` |
| `RC4-HMAC-EXP` | `RC4-HMAC` |
| `RC5` | `RC5` |
| `RC6-128` | `RC6` |
| `Rabbit` | `Rabbit` |
| `SEAL` | `SEAL` |
| `SEED-128-CBC` | `SEED` |
| `SHACAL-1` | `SHACAL` |
| `SHARK` | `SHARK` |
| `SM1-CBC` | `SM1` |
| `SM4` | `SM4` |
| `SNOW-3G` | `SNOW-3G` |
| `SNOW-V` | `SNOW-V` |
| `SOBER` | `SOBER` |
| `SOSEMANUK` | `SOSEMANUK` |
| `SSF33-ECB` | `SSF33` |
| `Salsa20` | `Salsa20` |
| `Sapphire` | `Sapphire` |
| `Serpent-128` | `Serpent` |
| `Skipjack` | `Skipjack` |
| `TCrypt` | `TCrypt` |
| `TEA` | `TEA` |
| `TUAK` | `TUAK` |
| `Threefish-256` | `Threefish` |
| `Twofish-128` | `Twofish` |
| `VMPC` | `VMPC` |
| `WAKE` | `WAKE` |
| `XChaCha20-Poly1305` | `XChaCha20` |
| `XTEA` | `XTEA` |
| `ZUC` | `ZUC` |
| `ZipCrypt` | `ZipCrypt` |
| `f8` | `f8` |

### Hash Functions and Checksums (55 patterns)

| Pattern | Entry |
|---------|-------|
| `Adler-32` | `Adler` |
| `Ascon-CXOF128` | `Ascon-CXOF128` |
| `Ascon-Hash256` | `Ascon-Hash256` |
| `Ascon-XOF128` | `Ascon-XOF128` |
| `BLAKE2b-256-HMAC` | `BLAKE2b` |
| `BLAKE2s-256-HMAC` | `BLAKE2s` |
| `BLAKE3-256` | `BLAKE3` |
| `CRC-32` | `CRC` |
| `FNV1-32` | `FNV1` |
| `FastHash` | `FastHash` |
| `Fletcher-32` | `Fletcher` |
| `GOSTR3411` | `GOSTR3411` |
| `GOSTR3411-2012-256` | `GOSTR3411-2012` |
| `HAS-160` | `HAS-160` |
| `HAVAL-3-256` | `HAVAL` |
| `MD2` | `MD2` |
| `MD4` | `MD4` |
| `MD5` | `MD5` |
| `MD5-extra` | `MD5` |
| `MD6-256` | `MD6` |
| `MDC-2` | `MDC-2` |
| `ParallelHash128` | `ParallelHash128` |
| `ParallelHash256` | `ParallelHash256` |
| `ParallelHashXOF128` | `ParallelHashXOF128` |
| `ParallelHashXOF256` | `ParallelHashXOF256` |
| `RIPEMD-160` | `RIPEMD` |
| `SHA-1` | `SHA` |
| `SHA-224` | `SHA` |
| `SHA-512/224` | `SHA` |
| `SHA-512/256` | `SHA` |
| `SHA1` | `SHA1` |
| `SHA224` | `SHA224` |
| `SHA256` | `SHA256` |
| `SHA3-224` | `SHA3` |
| `SHA3-256` | `SHA3` |
| `SHA3224` | `SHA3224` |
| `SHA3256` | `SHA3256` |
| `SHA3384` | `SHA3384` |
| `SHA3512` | `SHA3512` |
| `SHA384` | `SHA384` |
| `SHA512` | `SHA512` |
| `SHAKE128-256` | `SHAKE128` |
| `SHAKE256-256` | `SHAKE256` |
| `SM3` | `SM3` |
| `SNERFU` | `SNERFU` |
| `SipHash-128` | `SipHash` |
| `Skein-512` | `Skein` |
| `Tiger-192` | `Tiger` |
| `TupleHash128` | `TupleHash128` |
| `TupleHash256` | `TupleHash256` |
| `TupleHashXOF128` | `TupleHashXOF128` |
| `TupleHashXOF256` | `TupleHashXOF256` |
| `Whirlpool` | `Whirlpool` |
| `cSHAKE128-256` | `cSHAKE128` |
| `cSHAKE256-256` | `cSHAKE256` |

### Message Authentication Codes (23 patterns)

| Pattern | Entry |
|---------|-------|
| `AES-CMAC-128` | `AES-CMAC` |
| `AES-CMAC-PRF-128` | `AES-CMAC` |
| `CBC-MAC` | `CBC-MAC` |
| `GMAC-128` | `GMAC` |
| `GOST-28147-MAC` | `GOST-28147-MAC` |
| `HMAC-GOSTR3411` | `HMAC-GOSTR3411` |
| `HMAC-GOSTR3411-2012-256` | `HMAC-GOSTR3411-2012` |
| `HMAC-GOSTR3411-2012-512` | `HMAC-GOSTR3411-2012` |
| `HMAC-MD5` | `HMAC` |
| `HMAC-SHA-224` | `HMAC` |
| `HMAC-SHA-256` | `HMAC` |
| `HMAC-SHA-512/224` | `HMAC` |
| `HMACSHA1` | `HMACSHA1` |
| `HMACSHA256` | `HMACSHA256` |
| `HMACSHA384` | `HMACSHA384` |
| `HMACSHA512` | `HMACSHA512` |
| `KMAC128-256` | `KMAC128` |
| `KMAC256-256` | `KMAC256` |
| `KMACXOF128` | `KMACXOF128` |
| `KMACXOF256` | `KMACXOF256` |
| `Poly1305` | `Poly1305` |
| `Poly1305-AES` | `Poly1305` |
| `UMAC-128` | `UMAC` |

### Asymmetric Cryptography (68 patterns)

| Pattern | Entry |
|---------|-------|
| `BLS-BLS12-381` | `BLS` |
| `BlumGoldwasser` | `BlumGoldwasser` |
| `DLIES-2048-SHA-256` | `DLIES` |
| `DSA-2048-test` | `DSA` |
| `ECDAA-BN-P256` | `ECDAA` |
| `ECDH-Curve25519` | `ECDH` |
| `ECDH-P-256` | `ECDH` |
| `ECDSA-NoSuchCurve-SHA-256` | `ECDSA` |
| `ECDSA-P-256-SHA-256` | `ECDSA` |
| `ECIES-test-test` | `ECIES` |
| `Ed25519` | `Ed25519` |
| `Ed25519-foo` | `Ed25519` |
| `Ed448` | `Ed448` |
| `EdDSA-Ed25519` | `EdDSA` |
| `ElGamal-2048` | `ElGamal` |
| `FFDH-ffdhe3072` | `FFDH` |
| `FFDH-modp1024` | `FFDH` |
| `FFDH-modp2048` | `FFDH` |
| `FFDH-modp2048s256` | `FFDH` |
| `GOSTR3410` | `GOSTR3410` |
| `GOSTR3410-2012` | `GOSTR3410-2012` |
| `GOSTR3410-2012-256` | `GOSTR3410-2012` |
| `GOSTR3410-2012-512` | `GOSTR3410-2012` |
| `HPKE-test-test-test` | `HPKE` |
| `HSS` | `HSS` |
| `KAS1` | `KAS1` |
| `KAS2` | `KAS2` |
| `LMOTS-test` | `LMOTS` |
| `LMS-SHA-256` | `LMS` |
| `LMS-SHA-256/192` | `LMS` |
| `LMS-SHAKE256` | `LMS` |
| `LMS-SHAKE256/192` | `LMS` |
| `LMS-test` | `LMS` |
| `LUC-2048` | `LUC` |
| `MLS` | `MLS` |
| `MQV-test` | `MQV` |
| `McEliece` | `McEliece` |
| `NTRUEncrypt-test` | `NTRUEncrypt` |
| `OPAQUE-3DH` | `OPAQUE-3DH` |
| `RSA-OAEP-3072` | `RSAES-OAEP` |
| `RSA-PKCS1-1.5` | `RSAES-PKCS1` |
| `RSA-PSS-2048` | `RSASSA-PSS` |
| `RSAES-OAEP-3072` | `RSAES-OAEP` |
| `RSAES-PKCS1-2048` | `RSAES-PKCS1` |
| `RSASSA-PKCS1-2048` | `RSASSA-PKCS1` |
| `RSASSA-PKCS1-3072-SHA-256` | `RSASSA-PKCS1` |
| `RSASSA-PSS-3072` | `RSASSA-PSS` |
| `RSASSA-PSS-3072-SHA-256` | `RSASSA-PSS` |
| `Rabin-2048` | `Rabin` |
| `SM2` | `SM2` |
| `SM9-SIG` | `SM9` |
| `SPAKE2` | `SPAKE2` |
| `SPAKE2+` | `SPAKE2+` |
| `SRP-6a-test` | `SRP` |
| `SRTP` | `SRTP` |
| `X25519` | `ECDH` |
| `XMSS-SHA-256` | `XMSS` |
| `XMSS-SHA-256/192` | `XMSS` |
| `XMSS-SHAKE256` | `XMSS` |
| `XMSS-SHAKE256/192` | `XMSS` |
| `XMSS-test` | `XMSS` |
| `XMSSMT-SHA-256` | `XMSSMT` |
| `XMSSMT-SHA-256/192` | `XMSSMT` |
| `XMSSMT-SHA2-20/2-256` | `XMSSMT` |
| `XMSSMT-SHAKE256` | `XMSSMT` |
| `XMSSMT-SHAKE256/192` | `XMSSMT` |
| `XMSSMT-test` | `XMSSMT` |
| `XTR` | `XTR` |

### Post-quantum Cryptography (58 patterns)

| Pattern | Entry |
|---------|-------|
| `AIMer` | `AIMer` |
| `ALTEQ` | `ALTEQ` |
| `BIKE-L1` | `BIKE` |
| `CROSS` | `CROSS` |
| `ClassicMcEliece-348864` | `ClassicMcEliece` |
| `Dilithium-3` | `CRYSTALS-Dilithium` |
| `Dilithium-5-aes` | `CRYSTALS-Dilithium` |
| `FAEST-128s` | `FAEST` |
| `FN-DSA-512` | `FN-DSA` |
| `Falcon-512` | `Falcon` |
| `FireSaber` | `FireSaber` |
| `FrodoKEM-640` | `FrodoKEM` |
| `GeMSS-128` | `GeMSS` |
| `HAETAE` | `HAETAE` |
| `HAWK-512` | `HAWK` |
| `HQC-128` | `HQC` |
| `HashML-DSA-44` | `HashML-DSA` |
| `HashSLH-DSA-SHA2-128s` | `HashSLH-DSA` |
| `HashSLH-DSA-SHAKE-128s` | `HashSLH-DSA` |
| `Kyber-1024-90s` | `CRYSTALS-Kyber` |
| `Kyber-512` | `CRYSTALS-Kyber` |
| `LESS` | `LESS` |
| `LightSaber` | `LightSaber` |
| `MAYO-1` | `MAYO` |
| `MAYO-3` | `MAYO` |
| `ML-DSA-44-hedged` | `ML-DSA` |
| `ML-DSA-65` | `ML-DSA` |
| `ML-DSA-65-hedged` | `ML-DSA` |
| `ML-KEM-768` | `ML-KEM` |
| `MLDSA44-RSA2048-PSS-SHA256` | `MLDSA44` |
| `MLDSA65-RSA3072-PSS-SHA512` | `MLDSA65` |
| `MLDSA87-ECDSA-P384-SHA512` | `MLDSA87` |
| `MQOM` | `MQOM` |
| `Mirath` | `Mirath` |
| `NTRU-HPS` | `NTRU-HPS` |
| `NTRU-HRSS` | `NTRU-HRSS` |
| `NewHope` | `NewHope` |
| `PERK` | `PERK` |
| `Picnic` | `Picnic` |
| `QR-UOV` | `QR-UOV` |
| `RYDE` | `RYDE` |
| `Rainbow` | `Rainbow` |
| `SDitH` | `SDitH` |
| `SIKE-p434` | `SIKE` |
| `SLH-DSA-SHA2-128s` | `SLH-DSA` |
| `SLH-DSA-SHAKE-128s` | `SLH-DSA` |
| `SNOVA` | `SNOVA` |
| `SPHINCS+-haraka-192s` | `SPHINCS+` |
| `SPHINCS+-sha2-128s-robust` | `SPHINCS+` |
| `SPHINCS+-shake-256f-simple` | `SPHINCS+` |
| `SPHINCS-256` | `SPHINCS-256` |
| `SQIsign` | `SQIsign` |
| `SQIsign2D` | `SQIsign2D` |
| `Saber` | `Saber` |
| `UOV` | `UOV` |
| `ntrulpr761` | `ntrulpr761` |
| `qTESLA` | `qTESLA` |
| `sntrup761` | `sntrup761` |

### Key Derivation and Password Hashing (38 patterns)

| Pattern | Entry |
|---------|-------|
| `ANSI-KDF-X9.42-SHA-256` | `ANSI-KDF-X9.42` |
| `ANSI-KDF-X9.63-SHA-256` | `ANSI-KDF-X9.63` |
| `Argon2d` | `Argon2d` |
| `Argon2i` | `Argon2i` |
| `Argon2id` | `Argon2id` |
| `Argon2id-19456-2-1-16-0-0-32` | `Argon2id` |
| `CatKDF-KMAC` | `CatKDF` |
| `HKDF-SHA-1` | `HKDF` |
| `HKDF-SHA-256` | `HKDF` |
| `IKEv2-PRF-SHA-256` | `IKEv2-PRF` |
| `KeyCombine` | `KeyCombine` |
| `MGF1-SHA-256` | `MGF1` |
| `MSCash` | `MSCash` |
| `MSCash2` | `MSCash2` |
| `PBE` | `PBE` |
| `PBES1-SHA-256-DES` | `PBES1` |
| `PBES2-PBKDF2-AES` | `PBES2` |
| `PBKDF1-SHA-256` | `PBKDF1` |
| `PBKDF2-SHA-256` | `PBKDF2` |
| `PBKDF2-SHA3-256` | `PBKDF2` |
| `SP800-108-Counter-CMAC-3DES` | `SP800-108` |
| `SP800-108-Counter-HMAC-SHA-256` | `SP800-108` |
| `SP800-108-CounterKDF-HMAC` | `SP800-108` |
| `SP800-108-CounterKDF-HMAC-SHA-256-256` | `SP800-108` |
| `SP800-56C-OneStep-KMAC128` | `SP800-56C` |
| `SP800-56C-OneStep-SHA-256` | `SP800-56C` |
| `SP800-56C-TwoStep-CMAC-AES` | `SP800-56C` |
| `SP800-56C-TwoStep-CounterKDF-HMAC-SHA-256-256` | `SP800-56C` |
| `SP800_108_Counter` | `SP800-108` |
| `SSH-KDF-SHA-256` | `SSH-KDF` |
| `SSL30-PRF` | `SSL30-PRF` |
| `TLS10-PRF` | `TLS10-PRF` |
| `TLS12-PRF-SHA-256` | `TLS12-PRF` |
| `TLS13-HKDF-SHA-256` | `TLS13-HKDF` |
| `bcrypt-12` | `bcrypt` |
| `scrypt-16384-8-1` | `scrypt` |
| `yescrypt` | `yescrypt` |
| `yescrypt-14-8-1-0` | `yescrypt` |

### Random Number Generators (32 patterns)

| Pattern | Entry |
|---------|-------|
| `A5/1` | `A5/1` |
| `A5/1-something` | `A5/1` |
| `A5/2` | `A5/2` |
| `ANSIX931-AES` | `ANSIX931` |
| `BCryptGenRandom` | `BCryptGenRandom` |
| `CTR_DRBG-AES-256` | `CTR_DRBG` |
| `CTR_DRBG-AES-256-noDF` | `CTR_DRBG` |
| `Dual_EC_DRBG` | `Dual_EC_DRBG` |
| `Fortuna-AES` | `Fortuna` |
| `HMAC_DRBG-SHA-256` | `HMAC_DRBG` |
| `Hash_DRBG-SHA-512` | `Hash_DRBG` |
| `ISAAC` | `ISAAC` |
| `LCG` | `LCG` |
| `MT19937` | `MT19937` |
| `PCG` | `PCG` |
| `RBG1` | `RBG1` |
| `RBG2` | `RBG2` |
| `RBG3` | `RBG3` |
| `RBGC` | `RBGC` |
| `RC4-PRNG` | `RC4-PRNG` |
| `RDRAND` | `RDRAND` |
| `RDSEED` | `RDSEED` |
| `SP800-90B` | `SP800-90B` |
| `SplitMix64` | `SplitMix64` |
| `TPM_RNG` | `TPM_RNG` |
| `Xoroshiro` | `Xoroshiro` |
| `Xoshiro` | `Xoshiro` |
| `Yarrow-AES` | `Yarrow` |
| `dev-random` | `dev-random` |
| `dev-urandom` | `dev-urandom` |
| `getentropy` | `getentropy` |
| `getrandom` | `getrandom` |

### CycloneDX-specific Families (8 patterns)

| Pattern | Entry |
|---------|-------|
| `ECDHE-P-256` | `cdx:ECDHE` |
| `Ed25519ctx` | `cdx:Ed25519ctx` |
| `Ed25519ph` | `cdx:Ed25519ph` |
| `Ed448ctx` | `cdx:Ed448ctx` |
| `Ed448ph` | `cdx:Ed448ph` |
| `FFDHE-ffdhe4096` | `cdx:FFDHE` |
| `IKE1-PRF-DERIVE-SHA-256` | `cdx:IKE1_PRF_DERIVE` |
| `J-PAKE-ffdhe2048-HKDF-HMAC` | `cdx:J-PAKE` |
<!-- AUTOGEN:END tested-instance-patterns -->

## Appendix B: all Template Patterns tested

Pattern templates validated in `TEMPLATE` mode, organized by taxonomy. Templates may
contain wildcards (`*`), enumerations (`[a\|b]`, `(a\|b)`), and variable placeholders
(`{x}`). Enumeration values are checked against the controlled vocabulary. Generated from the test sources
(templates validated with an asserted registry entry).

<!-- AUTOGEN:BEGIN tested-template-patterns -->
149 patterns, extracted from the test sources by `scripts/autogen_derived.py`.

### Symmetric Ciphers (51 patterns)

| Pattern | Entry |
|---------|-------|
| `128-EEA1` | `128-EEA1` |
| `128-EEA3` | `128-EEA3` |
| `128-EIA1` | `128-EIA1` |
| `128-EIA3` | `128-EIA3` |
| `3DES[-{keyLength}][-{mode}]` | `3DES` |
| `3GPP-XOR[-KDF]` | `3GPP-XOR` |
| `3GPP-XOR[-MAC]` | `3GPP-XOR` |
| `AES-(128\|192\|256)-(GCM\|CCM)` | `AES` |
| `AES-[128\|192\|256]-*` | `AES` |
| `AES[-(128\|192\|256)]-GCM-SIV[-{tagLength}][-{ivLength}]` | `AES` |
| `AES[-(128\|192\|256)]-OCB[-{tagLength}]` | `AES` |
| `AES[-(128\|192\|256)]-SIV` | `AES` |
| `AES[-(128\|192\|256)][-(ECB\|CBC\|CFB(1\|8\|64\|128)\|OFB\|CTR\|XTS\|CTS)][-{padding}][-{ivlen}]` | `AES` |
| `AES[-(128\|192\|256)][-(GCM\|CCM)][-{tagLength}][-{ivLength}]` | `AES` |
| `AES[-(128\|192\|256)][-(GMAC\|CMAC)]` | `AES` |
| `AES[-(128\|192\|256)][-(KW\|KWP)]` | `AES` |
| `AES[-(128\|192\|256)][-(XCBC_MAC[_96])]` | `AES` |
| `ARIA-(128\|192\|256)[-{authmode}][-{padding}]` | `ARIA` |
| `Ascon-AEAD128` | `Ascon-AEAD128` |
| `Blowfish[-{keyLength}][-{mode}][-{padding}]` | `Blowfish` |
| `CAMELLIA-(128\|192\|256)[-{authmode}][-{padding}]` | `Camellia` |
| `CAST5[-{keyLength}][-{mode}]` | `CAST5` |
| `CAST6[-{keyLength}][-{mode}]` | `CAST6` |
| `CMEA` | `CMEA` |
| `ChaCha20` | `ChaCha20` |
| `ChaCha20-Poly1305` | `ChaCha20` |
| `DES[-{keyLength}][-{mode}]` | `DES` |
| `HC-128` | `HC` |
| `HC-256` | `HC` |
| `IDEA[-{mode}]` | `IDEA` |
| `Kuznyechik[-{mode}][-{padding}]` | `Grasshopper` |
| `MILENAGE[-KDF]` | `MILENAGE` |
| `MILENAGE[-MAC]` | `MILENAGE` |
| `Magma[-{mode}][-{padding}]` | `Magma` |
| `RABBIT` | `Rabbit` |
| `RC2[-{keyLength}][-{mode}]` | `RC2` |
| `RC4[-{keyLength}]` | `RC4` |
| `RC5[-{keyLength}][-{mode}]` | `RC5` |
| `RC6[-{keyLength}][-{mode}]` | `RC6` |
| `SEED-128-(CCM\|GCM)` | `SEED` |
| `SEED-128[-{mode}][-{padding}]` | `SEED` |
| `SM4-(GCM\|CCM)[-{tagLength}][-{ivLength}]` | `SM4` |
| `SM4[-(ECB\|CBC\|CFB\|OFB\|CTR\|XTS)][-{padding}][-{ivlen}]` | `SM4` |
| `Salsa20` | `Salsa20` |
| `Salsa20-Poly1305` | `Salsa20` |
| `Serpent-(128\|192\|256)[-{mode}][-{padding}]` | `Serpent` |
| `Skipjack[-{mode}][-{padding}]` | `Skipjack` |
| `TUAK[-KDF]` | `TUAK` |
| `TUAK[-MAC]` | `TUAK` |
| `Twofish-(128\|192\|256)[-{mode}][-{padding}]` | `Twofish` |
| `XChaCha20-Poly1305` | `XChaCha20` |

### Hash Functions and Checksums (19 patterns)

| Pattern | Entry |
|---------|-------|
| `Ascon-CXOF128` | `Ascon-CXOF128` |
| `Ascon-Hash256` | `Ascon-Hash256` |
| `Ascon-XOF128` | `Ascon-XOF128` |
| `BLAKE2b-(160\|256\|384\|512)` | `BLAKE2b` |
| `BLAKE2b-(160\|256\|384\|512)-HMAC` | `BLAKE2b` |
| `BLAKE2s-(160\|256)` | `BLAKE2s` |
| `BLAKE2s-(160\|256)-HMAC` | `BLAKE2s` |
| `BLAKE3[-{outputLength}]` | `BLAKE3` |
| `GOSTR3411` | `GOSTR3411` |
| `GOSTR3411-2012-(256\|512)` | `GOSTR3411-2012` |
| `MD2` | `MD2` |
| `MD4` | `MD4` |
| `MD5` | `MD5` |
| `RIPEMD-(128\|160\|256\|320)` | `RIPEMD` |
| `SHA-1` | `SHA` |
| `SHA3-(224\|256\|384\|512)` | `SHA3` |
| `SM3` | `SM3` |
| `SipHash[-{compressionRounds}-{finalizationRounds}]` | `SipHash` |
| `Whirlpool` | `Whirlpool` |

### Message Authentication Codes (5 patterns)

| Pattern | Entry |
|---------|-------|
| `AES-CMAC-PRF-128` | `AES-CMAC` |
| `HMAC-GOSTR3411-2012-(256\|512)` | `HMAC-GOSTR3411-2012` |
| `HMAC[-{hashAlgorithm}][-{tagLength}]` | `HMAC` |
| `Poly1305` | `Poly1305` |
| `UMAC[-(32\|64\|96\|128)]` | `UMAC` |

### Asymmetric Cryptography (17 patterns)

| Pattern | Entry |
|---------|-------|
| `BLS(13-381\|13-377\|BN254)` | `BLS` |
| `BLS[-{ellipticCurve}]` | `BLS` |
| `DSA[-{length}][-{hashAlgorithm}]` | `DSA` |
| `ECDSA[-{ellipticCurve}][-{hashAlgorithm}]` | `ECDSA` |
| `ElGamal[-{keyLength}]` | `ElGamal` |
| `GOSTR3410` | `GOSTR3410` |
| `GOSTR3410-2012-(256\|512)` | `GOSTR3410-2012` |
| `OPAQUE-3DH[-{group}][-{hashAlgorithm}][-{ksf}][-{kdf}][-{mac}]` | `OPAQUE-3DH` |
| `SM2[-256]` | `SM2` |
| `SM9-(ENC\|ENCRYPTION\|PKE\|PUBLICKEY-ENCRYPTION\|PUBLIC-KEY-ENCRYPTION)` | `SM9` |
| `SM9-(KEM\|KEYENCAPSULATION\|KEY-ENCAPSULATION)` | `SM9` |
| `SM9-(KEX\|KEYEXCHANGE\|KEY-EXCHANGE\|KEYAGREE\|KEY-AGREE\|KEYAGREEMENT\|KEY-AGREEMENT)` | `SM9` |
| `SM9-(SIG\|SIGNATURE)` | `SM9` |
| `SPAKE2+[-{group}][-{hashAlgorithm}][-{kdf}][-{mac}]` | `SPAKE2+` |
| `SPAKE2[-{group}][-{hashAlgorithm}][-{kdf}][-{mac}]` | `SPAKE2` |
| `XMSS-(SHA2\|SHAKE)[_{h}][_{nbits}]` | `XMSS` |
| `XMSSMT-(SHA2\|SHAKE)` | `XMSSMT` |

### Post-quantum Cryptography (5 patterns)

| Pattern | Entry |
|---------|-------|
| `HashML-DSA-(44\|65\|87)[-{hashAlgorithm}]` | `HashML-DSA` |
| `HashSLH-DSA-(SHA2\|SHAKE)-(128s\|128f\|192s\|192f\|256s\|256f)[-{hashAlgorithm}]` | `HashSLH-DSA` |
| `ML-DSA-(44\|65\|87)` | `ML-DSA` |
| `ML-KEM-(512\|768\|1024)` | `ML-KEM` |
| `SLH-DSA-(SHA2\|SHAKE)-(128s\|128f\|192s\|192f\|256s\|256f)` | `SLH-DSA` |

### Key Derivation and Password Hashing (12 patterns)

| Pattern | Entry |
|---------|-------|
| `ANSI-KDF-X9.42[-{hashAlgorithm}]` | `ANSI-KDF-X9.42` |
| `ANSI-KDF-X9.63[-{hashAlgorithm}]` | `ANSI-KDF-X9.63` |
| `HKDF[-{hashAlgorithm}]` | `HKDF` |
| `PBES1[-{encryptionAlgorithm}][-{kdf}][-{dkLen}][-{iterations}]` | `PBES1` |
| `PBES2[-{encryptionAlgorithm}][-{kdf}][-{dkLen}][-{iterations}]` | `PBES2` |
| `PBKDF1[-{hashAlgorithm}][-{iterations}][-{dkLen}]` | `PBKDF1` |
| `PBKDF2[-{hashAlgorithm}][-{iterations}][-{dkLen}]` | `PBKDF2` |
| `SSH-KDF[-{hashAlgorithm}]` | `SSH-KDF` |
| `TLS12-PRF[-RFC7627][-{hashAlgorithm}]` | `TLS12-PRF` |
| `TLS13-PRF` | `TLS13-HKDF` |
| `bcrypt[-{cost}]` | `bcrypt` |
| `scrypt[-{N}][-{r}][-{p}][-{dkLen}]` | `scrypt` |

### Random Number Generators (7 patterns)

| Pattern | Entry |
|---------|-------|
| `A5/1` | `A5/1` |
| `A5/2` | `A5/2` |
| `CTR_DRBG[-{cipherAlgorithm}][-{keyLength}]` | `CTR_DRBG` |
| `Fortuna[-{blockCipher}][-{hashAlgorithm}]` | `Fortuna` |
| `HMAC_DRBG[-{hashAlgorithm}]` | `HMAC_DRBG` |
| `Hash_DRBG[-{hashAlgorithm}]` | `Hash_DRBG` |
| `Yarrow[-{blockCipher}][-{hashAlgorithm}]` | `Yarrow` |

### CycloneDX-specific Families (33 patterns)

| Pattern | Entry |
|---------|-------|
| `CMAC` | `cdx:CMAC` |
| `CMAC[-{cipherAlgorithm}][-{length}]` | `cdx:CMAC` |
| `EC-ElGamal[-{ellipticCurve}]` | `cdx:EC-ElGamal` |
| `ECMQV[-{ellipticCurve}]` | `cdx:ECMQV` |
| `Ed` | `cdx:Ed` |
| `FFMQV[-{namedGroup}]` | `cdx:FFMQV` |
| `GOST28147[-{mode}][-{padding}]` | `cdx:GOST28147` |
| `GOST28147_MAC` | `cdx:GOST28147_MAC` |
| `GOST38147[-{mode}][-{padding}]` | `cdx:GOST38147` |
| `GOST38147_MAC` | `cdx:GOST38147_MAC` |
| `GOSTR3411_HMAC` | `cdx:GOSTR3411_HMAC` |
| `IKE1_Extended_DERIVE` | `cdx:IKE1_Extended_DERIVE` |
| `IKE1_PRF_DERIVE` | `cdx:IKE1_PRF_DERIVE` |
| `IKE2_PRF_PLUS_DERIVE[-{hashAlgorithm}]` | `cdx:IKE2_PRF_PLUS_DERIVE` |
| `IKE_PRF_DERIVE[-{hashAlgorithm}]` | `cdx:IKE_PRF_DERIVE` |
| `J-PAKE[-{ellipticCurve}][-{kdf}][-{mac}]` | `cdx:J-PAKE` |
| `PBMAC1` | `cdx:PBMAC1` |
| `PBMAC1[-{macAlgorithm}][-{hashAlgorithm}][-{iterations}][-{dkLen}]` | `cdx:PBMAC1` |
| `RSA-X9.31[-{hashAlgorithm}][-{keyLength}]` | `cdx:RSA-X931` |
| `SP800_108_CounterKDF` | `cdx:SP800_108_CounterKDF` |
| `SP800_108_DoublePipelineKDF` | `cdx:SP800_108_DoublePipelineKDF` |
| `SP800_108_FeedbackKDF` | `cdx:SP800_108_FeedbackKDF` |
| `SP800_108_KMAC` | `cdx:SP800_108_KMAC` |
| `SP800_56C_OneStep[-{auxFunction}][-{dkmLength}]` | `cdx:SP800_56C_OneStep` |
| `SP800_56C_TwoStep_CounterKDF` | `cdx:SP800_56C_TwoStep_CounterKDF` |
| `SP800_56C_TwoStep_DoublePipelineKDF` | `cdx:SP800_56C_TwoStep_DoublePipelineKDF` |
| `SP800_56C_TwoStep_FeedbackKDF` | `cdx:SP800_56C_TwoStep_FeedbackKDF` |
| `SRP-3[-{hashAlgorithm}][-{namedGroup}]` | `cdx:SRP-3` |
| `SRP-6[-{hashAlgorithm}][-{namedGroup}]` | `cdx:SRP-6` |
| `TLS1-PRF[-RFC7627]` | `cdx:TLS1-PRF` |
| `WOTSP-(SHA2\|SHAKE)[_{nbits}]` | `cdx:WOTSP` |
| `X3DH` | `cdx:X3DH` |
| `X3DH[-{hashAlgorithm}]` | `cdx:X3DH` |
<!-- AUTOGEN:END tested-template-patterns -->
