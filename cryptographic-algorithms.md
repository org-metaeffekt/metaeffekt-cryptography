# Cryptographic Algorithms

> Complete taxonomy of cryptographic algorithms, hash functions, MACs, KDFs, KEMs, signature schemes,
> and random number generators covered in this repository.
>
> **Columns:**
> - **Id** — machine-readable kebab-case identifier
> - **Name** — full name and common aliases
> - **Crypto Class** — category in the taxonomy
> - **OID** — ASN.1 Object Identifier (algorithm-level, where standardised; variant-level OIDs in References)
> - **Pattern** — representative CycloneDX pattern; `[a|b]` = enumeration choice, `{x}` = variable, `*` = wildcard
> - **References** — primary standards and specifications
>
> **Sources:** FIPS 140-3 · FIPS 180-4 · FIPS 186-5 · FIPS 197 · FIPS 198-1 · FIPS 202 · FIPS 203/204/205 ·
> FIPS 206 (in development) · NIST SP 800-38 series · SP 800-56A/B/C · SP 800-57 · SP 800-90A/B/C · SP 800-108 ·
> SP 800-131A · SP 800-132 · SP 800-135 · SP 800-186 · SP 800-208 · BSI TR-02102-1 (2026-01) ·
> BSI AIS 20/31 v3 · RFC 5869 · RFC 7539 · RFC 8017 · RFC 8032 · RFC 8391 · RFC 8439 · RFC 8554 · RFC 9180 ·
> CycloneDX Cryptography Registry · SPDX Cryptographic Algorithm List

---

## Taxonomy

```
Cryptographic Algorithms
├── Symmetric
│   ├── Block Ciphers
│   │   ├── Approved  (AES, CAMELLIA, ARIA, SEED, SM4)
│   │   └── Legacy / deprecated  (3DES, DES, Blowfish, Twofish, IDEA, CAST5, CAST6, RC2, RC5, RC6, Serpent, GOST-28147)
│   ├── Stream Ciphers  (ChaCha20, XChaCha20, RC4)
│   └── Block Cipher Modes
│       ├── AEAD  (GCM, CCM, OCB, GCM-SIV, SIV)
│       ├── Confidentiality only  (CBC, CTR, CFB, OFB, XTS)
│       ├── Key wrapping  (KW, KWP)
│       └── Disallowed  (ECB)
│
├── Hash Functions
│   ├── SHA-2 Family  (SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256)
│   ├── SHA-3 / Keccak  (SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256, cSHAKE128, cSHAKE256)
│   ├── BLAKE Family  (BLAKE2b, BLAKE2s, BLAKE3)
│   ├── Lightweight / Ascon  (Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128)
│   ├── National / regional  (SM3, GOSTR3411-2012)
│   ├── Legacy / deprecated  (SHA-1, MD5, MD4)
│   └── Non-cryptographic checksums  (CRC, Adler, Fletcher, FNV, SipHash)
│
├── Message Authentication Codes (MAC)
│   ├── HMAC  (HMAC-SHA-*)
│   ├── Block-Cipher MAC  (CMAC, GMAC, CBC-MAC)
│   ├── Keccak MAC  (KMAC128, KMAC256)
│   ├── Universal Hash  (UMAC, Poly1305)
│   └── Authenticated Encryption Tag  (GCM Tag via GMAC)
│
├── Key Encapsulation and asymmetric Encryption
│   ├── Classical  (RSAES-OAEP, RSAES-PKCS1, DLIES, ECIES)
│   ├── Post-quantum (standardised)  (ML-KEM-512/768/1024)
│   ├── Post-quantum (selected)  (HQC-128/192/256)
│   └── Post-quantum (candidates)  (FrodoKEM, Classic McEliece, BIKE, NTRU, Saber, SIKE — broken)
│
├── Hybrid Public-Key Encryption (HPKE)  (DHKEM + KDF + AEAD ciphersuites)
│
├── Digital Signatures (stateless)
│   ├── Classical
│   │   ├── RSA  (RSASSA-PSS, RSASSA-PKCS1)
│   │   ├── Elliptic Curve  (ECDSA, EdDSA / Ed25519 / Ed448)
│   │   ├── Pairing-based  (BLS, SM9)
│   │   └── Finite Field  (DSA)
│   ├── Post-quantum (NIST-standardised)
│   │   ├── Lattice  (ML-DSA-44/65/87, HashML-DSA, FN-DSA-512/1024)
│   │   └── Hash-based stateless  (SLH-DSA, HashSLH-DSA)
│   └── Candidates  (MAYO, HAWK, CROSS, FAEST, SQIsign, …)
│
├── Digital Signatures (stateful)
│   └── Hash-based  (LMS, LMOTS, HSS, XMSS, XMSS^MT)
│
├── Composite and Hybrid Constructs  (Composite ML-DSA signatures; hybrid KEMs x25519kyber768, p256mlkem768)
│
├── Key Agreement
│   ├── Elliptic Curve  (ECDH, HPKE, MQV, BLS)
│   ├── Finite Field  (FFDH)
│   └── Password-authenticated  (SPAKE2, SPAKE2+, OPAQUE-3DH, J-PAKE, SRP)
│
├── Named Curves and Groups
│   ├── Weierstrass (prime field)  (P-192…P-521, W-25519/W-448, Brainpool, secp256k1, SM2, GOST)
│   ├── Binary (deprecated)  (Koblitz K-233…K-571, pseudorandom B-233…B-571)
│   ├── Montgomery  (Curve25519, Curve448)
│   ├── Twisted Edwards  (Edwards25519/Edwards448, E448, GOST twisted-Edwards)
│   ├── Pairing-friendly  (BN-P256, BN-P638, BLS12-381)
│   ├── Prime-order Groups  (ristretto255, decaf448)
│   └── Finite-field Groups  (FFDHE 2048–8192)
│
├── Key Derivation Functions (KDF)
│   ├── General-purpose  (HKDF, SP800-108, SP800-56C, ANSI X9.42/X9.63)
│   ├── Password-based  (PBKDF2, bcrypt, scrypt, Argon2, yescrypt)
│   └── Protocol-specific  (TLS PRF, IKEv2 PRF, SSH KDF)
│
├── Padding and Encoding Schemes  (OAEP, PSS, PKCS#1 v1.5, MGF1, PKCS#7)
│
├── Frameworks (PKCS / CMS / ASN.1)  (PKCS#1/7/8/12, CMS)
│
└── Random Number Generators
    ├── TRNG / Entropy Sources  (physical noise, OS APIs, hardware)
    ├── DRBG / CSPRNG (NIST SP 800-90A)  (Hash_DRBG, HMAC_DRBG, CTR_DRBG)
    ├── DRBG / CSPRNG (Accumulator)  (Fortuna, Yarrow)
    ├── DRBG / CSPRNG (Stream-Cipher)  (ChaCha20-DRNG)
    └── Non-cryptographic PRNG (statistical only)  (MT19937, Xoshiro, PCG, LCG)
```

---

## 1. Symmetric Block Ciphers

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `aes` | AES (Advanced Encryption Standard) · Rijndael | Symmetric block cipher | `2.16.840.1.101.3.4.1` (arc) | `AES-[128\|192\|256]-*` | FIPS 197; SP 800-38 series; SP 800-57 |
| `2tdea` | 2TDEA (Two-Key Triple DES) | Symmetric block cipher (disallowed) | — | `2TDEA` | SP 800-57 Table 2 (≤80-bit security); SP 800-131A (disallowed for applying protection) |
| `3des` | Triple DES · 3DES · 3TDEA · TDEA | Symmetric block cipher (legacy) | `1.2.840.113549.3.7` | `3DES-*` | SP 800-131A Rev 2 (disallowed for enc after 2023); NIST IR 8214C |
| `des` | DES (Data Encryption Standard) | Symmetric block cipher (broken) | `1.3.14.3.2.7` | `DES-*` | FIPS 46-3 (withdrawn); SP 800-131A (disallowed) |
| `camellia` | Camellia | Symmetric block cipher | `1.2.392.200011.61.1.1.1` (arc) | `CAMELLIA-[128\|256]-*` | ISO/IEC 18033-3; BSI TR-02102-1 |
| `aria` | ARIA | Symmetric block cipher | `1.2.410.200004.1.1.1` (arc) | `ARIA-[128\|192\|256]-*` | Korean standard KS X 1213; RFC 5794 |
| `seed` | SEED | Symmetric block cipher | `1.2.410.200004.1.3` | `SEED-*` | Korean standard KS X 1213; RFC 4269 |
| `sm4` | SM4 · SMS4 | Symmetric block cipher | `1.2.156.10197.1.104` | `SM4-*` | GM/T 0002-2012; ISO/IEC 18033-3 |
| `blowfish` | Blowfish | Symmetric block cipher (deprecated) | — | `Blowfish-*` | Schneier 1993; 64-bit block — deprecated |
| `twofish` | Twofish | Symmetric block cipher | — | `Twofish-[128\|192\|256]-*` | AES finalist (1998) |
| `idea` | IDEA (International Data Encryption Algorithm) | Symmetric block cipher (deprecated) | `1.3.6.1.4.1.188.7.1.1.2` | `IDEA-*` | Lai & Massey 1991; BSI removed |
| `cast5` | CAST-128 · CAST5 | Symmetric block cipher (deprecated) | `1.2.840.113533.7.66.10` | `CAST5-*` | RFC 2144; 64-bit block |
| `cast6` | CAST-256 · CAST6 | Symmetric block cipher | — | `CAST6-[128\|192\|256]-*` | RFC 2612 |
| `cast3` | CAST3 | Symmetric block cipher (legacy, proprietary) | `1.2.840.113533.7.66.3` (cast3CBC) | `CAST3-*` | Entrust/Nortel; no public specification |
| `rc2` | RC2 · ARC2 | Symmetric block cipher (disallowed) | `1.2.840.113549.3.2` | `RC2-*` | RFC 2268; SP 800-131A (disallowed) |
| `rc5` | RC5 | Symmetric block cipher (deprecated) | `1.2.840.113549.3.8` | `RC5-*` | Rivest 1994 |
| `rc6` | RC6 | Symmetric block cipher | — | `RC6-[128\|192\|256]-*` | AES finalist (1998) |
| `serpent` | Serpent | Symmetric block cipher | — | `Serpent-[128\|192\|256]-*` | AES finalist (1998) |
| `gost-28147-89` | GOST 28147-89 | Symmetric block cipher (legacy; implementation-defined S-boxes) | `1.2.643.2.2.21` | `GOST-28147-*` | GOST 28147-89; RFC 5830 / RFC 4357 |
| `magma` | Magma | Symmetric block cipher (64-bit; fixed S-boxes) | `1.2.643.7.1.1.5.1` | `Magma-*` | GOST R 34.12-2015; RFC 8891 |
| `grasshopper` | Grasshopper · Kuznyechik | Symmetric block cipher (128-bit) | `1.2.643.7.1.1.5.2` | `Grasshopper-*` | GOST R 34.12-2015; RFC 7801 |

---

## 2. Symmetric Stream Ciphers

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `chacha20` | ChaCha20 · ChaCha | Stream cipher | — | `ChaCha20-*` | RFC 8439; Bernstein 2008 |
| `xchacha20` | XChaCha20 (extended nonce) | Stream cipher | — | `XChaCha20-*` | draft-irtf-cfrg-xchacha; 192-bit nonce |
| `rc4` | RC4 · ARC4 · ARCFOUR | Stream cipher (disallowed) | — | `RC4-*` | RFC 7465 (banned in TLS); SP 800-131A (disallowed) |
| `salsa20` | Salsa20 | Stream cipher | — | `Salsa20-*` | Bernstein 2007; eSTREAM portfolio (Salsa10 = 10-round reduced variant) |
| `grain-128` | Grain-128AEAD | Stream cipher (lightweight) | — | `Grain-128-*` | ISO/IEC 29192-3 |

---

## 3. Block Cipher Modes

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `aes-ecb` | AES-ECB (Electronic Code Book) | Block cipher mode — disallowed | `2.16.840.1.101.3.4.1.1` (128) · `.21` (192) · `.41` (256) | `AES-[128\|192\|256]-ECB` | SP 800-38A; FIPS 197 (disallowed for multi-block) |
| `aes-cbc` | AES-CBC (Cipher Block Chaining) | Block cipher mode — confidentiality | `2.16.840.1.101.3.4.1.2` (128) · `.22` (192) · `.42` (256) | `AES-[128\|192\|256]-CBC` | SP 800-38A |
| `aes-ctr` | AES-CTR (Counter) | Block cipher mode — confidentiality | — | `AES-[128\|192\|256]-CTR` | SP 800-38A |
| `aes-cfb128` | AES-CFB128 (Cipher Feedback, 128-bit segment) | Block cipher mode — confidentiality | `2.16.840.1.101.3.4.1.4` (128) · `.24` (192) · `.44` (256) | `AES-[128\|192\|256]-CFB128` | SP 800-38A |
| `aes-ofb` | AES-OFB (Output Feedback) | Block cipher mode — confidentiality | `2.16.840.1.101.3.4.1.3` (128) · `.23` (192) · `.43` (256) | `AES-[128\|192\|256]-OFB` | SP 800-38A |
| `aes-xts` | AES-XTS (XEX Tweakable Block Cipher with Ciphertext Stealing) | Block cipher mode — storage only | — | `AES-[128\|256]-XTS` | SP 800-38E; IEEE 1619 |
| `aes-gcm` | AES-GCM (Galois/Counter Mode) | AEAD mode | `2.16.840.1.101.3.4.1.6` (128) · `.26` (192) · `.46` (256) | `AES-[128\|192\|256]-GCM` | SP 800-38D; FIPS 197 |
| `aes-ccm` | AES-CCM (Counter with CBC-MAC) | AEAD mode | `2.16.840.1.101.3.4.1.7` (128) · `.27` (192) · `.47` (256) | `AES-[128\|192\|256]-CCM` | SP 800-38C; RFC 3610 |
| `aes-gcm-siv` | AES-GCM-SIV (Nonce-Misuse Resistant) | AEAD mode | — | `AES-[128\|256]-GCM-SIV` | RFC 8452 |
| `aes-ocb` | AES-OCB (Offset Code Book) | AEAD mode | — | `AES-[128\|192\|256]-OCB` | RFC 7253 |
| `aes-siv` | AES-SIV (Synthetic IV) | Deterministic AEAD | — | `AES-[128\|256]-SIV` | RFC 5297 |
| `aes-cfb1` | AES-CFB1 (Cipher Feedback, 1-bit segment) | Block cipher mode — confidentiality | — | `AES-[128\|192\|256]-CFB1` | SP 800-38A |
| `aes-cfb8` | AES-CFB8 (Cipher Feedback, 8-bit segment) | Block cipher mode — confidentiality | — | `AES-[128\|192\|256]-CFB8` | SP 800-38A |
| `aes-pcbc` | AES-PCBC (Propagating CBC) | Block cipher mode — legacy | — | `AES-[128\|192\|256]-PCBC` | —; error-propagating CBC variant; no NIST standard |
| `aes-cts` | AES-CTS (Ciphertext Stealing) | Block cipher mode — confidentiality | — | `AES-[128\|192\|256]-CTS` | SP 800-38A §E; avoids padding for CBC |
| `aes-kw` | AES-KW (Key Wrap) | Key wrapping | `2.16.840.1.101.3.4.1.5` (128) · `.25` (192) · `.45` (256) | `AES-KW-[128\|192\|256]` | SP 800-38F; RFC 3394 |
| `aes-kwp` | AES-KWP (Key Wrap with Padding) | Key wrapping | — | `AES-KWP-[128\|192\|256]` | SP 800-38F; RFC 5649 |
| `3des-tkw` | 3DES-TKW (Triple-DES Key Wrap) | Key wrapping (legacy) | — | `3DES-TKW` | SP 800-38F §6.3; key-wrapping only; 3DES deprecated |
| `aes-eax` | AES-EAX | AEAD mode | — | `AES-[128\|192\|256]-EAX` | Bellare, Rogaway & Wagner 2003; no NIST standard |
| `aes-cwc` | AES-CWC (Carter-Wegman + CTR) | AEAD mode | — | `AES-[128\|192\|256]-CWC` | Kohno et al. 2004; largely superseded by GCM |
| `aes-iapm` | AES-IAPM (Integrity-Aware Parallelisable Mode) | AEAD mode (historical) | — | `AES-[128\|192\|256]-IAPM` | Jutla 2001; superseded by OCB/GCM |
| `aes-ff1` | AES-FF1 (Format-Preserving Encryption) | Format-preserving encryption | — | `AES-FF1-{radix}` | NIST SP 800-38G; FF1 algorithm |
| `aes-ff3-1` | AES-FF3-1 (Format-Preserving Encryption) | Format-preserving encryption | — | `AES-FF3-1-{radix}` | NIST SP 800-38G Rev 1; replaces FF3 after attack |
| `aes-lrw` | AES-LRW (Liskov-Rivest-Wagner) | Block cipher mode — tweakable | — | `AES-[128\|256]-LRW` | Liskov, Rivest & Wagner 2002; predecessor to XTS |
| `aes-xex` | AES-XEX (XEX — XOR-Encrypt-XOR) | Block cipher mode — tweakable | — | `AES-[128\|256]-XEX` | Rogaway 2004; basis of XTS mode |
| `aes-cmc` | AES-CMC (CBC-Mask-CBC) | Block cipher mode — wide-block | — | `AES-[128\|256]-CMC` | Halevi & Rogaway 2003 |
| `aes-eme` | AES-EME / AES-EME2 (Encrypt-Mix-Encrypt) | Block cipher mode — wide-block | — | `AES-[128\|256]-EME` | Halevi 2004; EME2 / EME* variants |
| `aes-hctr2` | AES-HCTR2 | Block cipher mode — wide-block (length-preserving) | — | `AES-[128\|256]-HCTR2` | Adiantum; Google 2018; storage on low-end devices |
| `chacha20-poly1305` | ChaCha20-Poly1305 | AEAD mode | `1.2.840.113549.1.9.16.3.18` (CMS) | `ChaCha20-Poly1305` | RFC 8439; BSI TR-02102-1 |
| `xchacha20-poly1305` | XChaCha20-Poly1305 | AEAD mode | — | `XChaCha20-Poly1305` | draft-irtf-cfrg-xchacha |
| `adiantum` | Adiantum (ChaCha12 + AES-HCTR2 + Poly1305) | Length-preserving AEAD mode (disk/storage) | — | `Adiantum-*` | Crowley & Biggers 2018; Android for ARMv7 devices |
| `ascon-aead128` | Ascon-AEAD128 | Lightweight AEAD (sponge-based) | — | `Ascon-AEAD128` | NIST SP 800-232; Dobraunig et al. 2021; 128-bit key, 128-bit tag, 128-bit nonce |

---

## 4. Hash Functions

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `sha-1` | SHA-1 · SHA | Hash function (deprecated) | `1.3.14.3.2.26` | `SHA-1` | FIPS 180-4; SP 800-131A (disallowed for digital signatures) |
| `sha-224` | SHA-224 · SHA2-224 | Hash function | `2.16.840.1.101.3.4.2.4` | `SHA-224` | FIPS 180-4; NIST schedule of 2026-12-30: deprecated through 2030, disallowed from 2031 |
| `sha-256` | SHA-256 · SHA2-256 | Hash function | `2.16.840.1.101.3.4.2.1` | `SHA-256` | FIPS 180-4; SP 800-57 |
| `sha-384` | SHA-384 · SHA2-384 | Hash function | `2.16.840.1.101.3.4.2.2` | `SHA-384` | FIPS 180-4; SP 800-57 |
| `sha-512` | SHA-512 · SHA2-512 | Hash function | `2.16.840.1.101.3.4.2.3` | `SHA-512` | FIPS 180-4; SP 800-57 |
| `sha-512-224` | SHA-512/224 | Hash function | `2.16.840.1.101.3.4.2.5` | `SHA-512-224` | FIPS 180-4 |
| `sha-512-256` | SHA-512/256 | Hash function | `2.16.840.1.101.3.4.2.6` | `SHA-512-256` | FIPS 180-4 |
| `sha3-224` | SHA3-224 · Keccak-224 | Hash function (SHA-3) | `2.16.840.1.101.3.4.2.7` | `SHA3-224` | FIPS 202 |
| `sha3-256` | SHA3-256 · Keccak-256 | Hash function (SHA-3) | `2.16.840.1.101.3.4.2.8` | `SHA3-256` | FIPS 202 |
| `sha3-384` | SHA3-384 · Keccak-384 | Hash function (SHA-3) | `2.16.840.1.101.3.4.2.9` | `SHA3-384` | FIPS 202 |
| `sha3-512` | SHA3-512 · Keccak-512 | Hash function (SHA-3) | `2.16.840.1.101.3.4.2.10` | `SHA3-512` | FIPS 202 |
| `shake128` | SHAKE128 | Extendable-output function (XOF) | `2.16.840.1.101.3.4.2.11` | `SHAKE128[-{outputLength}]` | FIPS 202 |
| `shake256` | SHAKE256 | Extendable-output function (XOF) | `2.16.840.1.101.3.4.2.12` | `SHAKE256[-{outputLength}]` | FIPS 202 |
| `cshake128` | cSHAKE128 (customisable SHAKE128) | Extendable-output function (XOF) | — | `cSHAKE128[-{outputLength}]` | NIST SP 800-185 |
| `cshake256` | cSHAKE256 (customisable SHAKE256) | Extendable-output function (XOF) | — | `cSHAKE256[-{outputLength}]` | NIST SP 800-185 |
| `blake2b` | BLAKE2b · BLAKE2b-256 · BLAKE2b-512 | Hash function | `1.3.6.1.4.1.1722.12.2.1.8` (BLAKE2b-256) | `BLAKE2b-{outputLength}` | RFC 7693 |
| `blake2s` | BLAKE2s · BLAKE2s-256 | Hash function | `1.3.6.1.4.1.1722.12.2.2.8` (BLAKE2s-256) | `BLAKE2s-{outputLength}` | RFC 7693 |
| `blake3` | BLAKE3 | Hash function / XOF | — | `BLAKE3[-{outputLength}]` | BLAKE3 spec 2020 |
| `ascon-hash256` | Ascon-Hash256 | Lightweight hash function (sponge-based) | — | `Ascon-Hash256` | NIST SP 800-232; fixed 256-bit output |
| `ascon-xof128` | Ascon-XOF128 | Lightweight extendable-output function (sponge) | — | `Ascon-XOF128` | NIST SP 800-232; variable-length output, 128-bit security |
| `ascon-cxof128` | Ascon-CXOF128 | Lightweight customisable XOF (sponge) | — | `Ascon-CXOF128` | NIST SP 800-232; customisation string support |
| `sm3` | SM3 | Hash function | `1.2.156.10197.1.401` | `SM3` | GM/T 0004-2012; ISO/IEC 10118-3 |
| `gostr3411-2012` | GOST R 34.11-2012 · Streebog | Hash function | `1.2.643.7.1.1.2.2` (256) · `1.2.643.7.1.1.2.3` (512) | `GOSTR3411-2012-[256\|512]` | RFC 6986; GOST R 34.11-2012 |
| `md5` | MD5 | Hash function (broken) | `1.2.840.113549.2.5` | `MD5` | RFC 1321; SP 800-131A (disallowed) |
| `md4` | MD4 | Hash function (broken) | `1.2.840.113549.2.4` | `MD4` | RFC 1320 (disallowed) |
| `tuplehash128` | TupleHash128 | Keccak-based hash (tuple of strings) | — | `TupleHash128[-{outputLength}]` | NIST SP 800-185 |
| `tuplehash256` | TupleHash256 | Keccak-based hash (tuple of strings) | — | `TupleHash256[-{outputLength}]` | NIST SP 800-185 |
| `tuplehashxof128` | TupleHashXOF128 | Keccak-based XOF (tuple of strings) | — | `TupleHashXOF128` | NIST SP 800-185 |
| `tuplehashxof256` | TupleHashXOF256 | Keccak-based XOF (tuple of strings) | — | `TupleHashXOF256` | NIST SP 800-185 |
| `parallelhash128` | ParallelHash128 | Keccak-based parallelisable hash | — | `ParallelHash128[-{outputLength}]` | NIST SP 800-185 |
| `parallelhash256` | ParallelHash256 | Keccak-based parallelisable hash | — | `ParallelHash256[-{outputLength}]` | NIST SP 800-185 |
| `parallelhashxof128` | ParallelHashXOF128 | Keccak-based parallelisable XOF | — | `ParallelHashXOF128` | NIST SP 800-185 |
| `parallelhashxof256` | ParallelHashXOF256 | Keccak-based parallelisable XOF | — | `ParallelHashXOF256` | NIST SP 800-185 |
| `gostr3411` | GOST R 34.11-94 | Hash function (deprecated) | `1.2.643.2.2.9` | `GOSTR3411-*` | GOST R 34.11-94 (superseded by GOST R 34.11-2012) |
| `siphash` | SipHash · SipHash-2-4 | Keyed hash / PRF (non-cryptographic use only) | — | `SipHash-{outputLength}` | Aumasson & Bernstein 2012 |

---

## 5. Message Authentication Codes (MAC)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `hmac` | HMAC | Keyed hash MAC | `1.2.840.113549.2.7` (SHA-1) · `.8` (SHA-224) · `.9` (SHA-256) · `.10` (SHA-384) · `.11` (SHA-512) | `HMAC[-{hashAlgorithm}]` | FIPS 198-1; RFC 2104; SP 800-107 |
| `hmac-sha1` | HMAC-SHA-1 | Keyed hash MAC | `1.2.840.113549.2.7` | `HMAC-SHA-1` | FIPS 198-1; NIST schedule of 2026-12-30: deprecated through 2030, disallowed from 2031 |
| `hmac-sha256` | HMAC-SHA-256 | Keyed hash MAC | `1.2.840.113549.2.9` | `HMAC-SHA-256` | FIPS 198-1; SP 800-57 |
| `hmac-sha384` | HMAC-SHA-384 | Keyed hash MAC | `1.2.840.113549.2.10` | `HMAC-SHA-384` | FIPS 198-1 |
| `hmac-sha512` | HMAC-SHA-512 | Keyed hash MAC | `1.2.840.113549.2.11` | `HMAC-SHA-512` | FIPS 198-1 |
| `hmac-sha3-256` | HMAC-SHA3-256 | Keyed hash MAC | — | `HMAC-SHA3-256` | FIPS 198-1; FIPS 202 |
| `hmac-sha3-384` | HMAC-SHA3-384 | Keyed hash MAC | — | `HMAC-SHA3-384` | FIPS 198-1; FIPS 202 |
| `hmac-sha3-512` | HMAC-SHA3-512 | Keyed hash MAC | — | `HMAC-SHA3-512` | FIPS 198-1; FIPS 202 |
| `aes-cmac` | AES-CMAC · OMAC1 | Block cipher MAC | `0.4.0.127.0.7.1.1.4.1.2` | `AES-CMAC[-{keyLength}]` | SP 800-38B; RFC 4493 |
| `kmac128` | KMAC128 | Keccak-based MAC | `2.16.840.1.101.3.4.2.19` | `KMAC128[-{outputLength}]` | NIST SP 800-185 |
| `kmac256` | KMAC256 | Keccak-based MAC | `2.16.840.1.101.3.4.2.20` | `KMAC256[-{outputLength}]` | NIST SP 800-185 |
| `kmacxof128` | KMACXOF128 | Keccak-based MAC (XOF mode) | — | `KMACXOF128` | NIST SP 800-185 |
| `kmacxof256` | KMACXOF256 | Keccak-based MAC (XOF mode) | — | `KMACXOF256` | NIST SP 800-185 |
| `poly1305` | Poly1305 · Poly1305-AES | One-time polynomial MAC | — | `Poly1305[-{cipherAlgorithm}]` | RFC 8439; Bernstein 2005 |
| `gmac` | GMAC (GCM used as MAC) | Block cipher MAC | — | `AES-[128\|192\|256]-GMAC` | SP 800-38D |
| `umac` | UMAC | Universal hash-based MAC | — | `UMAC-[32\|64\|96\|128]` | RFC 4418 |
| `cbc-mac` | CBC-MAC | Block cipher MAC (deprecated standalone use) | — | `CBC-MAC-*` | ANSI X9.19 (legacy) |
| `hmac-gostr3411` | HMAC-GOST R 34.11-94 | Keyed hash MAC (legacy) | `1.2.643.2.2.10` | `HMAC-GOSTR3411` | RFC 4357 |
| `hmac-gostr3411-2012` | HMAC-GOST R 34.11-2012 (Streebog) | Keyed hash MAC | `1.2.643.7.1.1.4.1` (256) · `1.2.643.7.1.1.4.2` (512) | `HMAC-GOSTR3411-2012-[256\|512]` | RFC 7836; RFC 9215 |
| `gost-28147-mac` | GOST 28147-89 MAC (imitovstavka) | Block cipher MAC (legacy) | `1.2.643.2.2.22` | `GOST-28147-MAC` | RFC 4357 |

---

## 6. Key Encapsulation and asymmetric Encryption

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `rsaes-oaep` | RSAES-OAEP (RSA with Optimal Asymmetric Encryption Padding) | Asymmetric encryption | `1.2.840.113549.1.1.7` | `RSAES-OAEP-{keyLength}-{hashAlgorithm}` | RFC 8017; SP 800-131A |
| `rsaes-pkcs1` | RSAES-PKCS1-v1.5 | Asymmetric encryption (deprecated) | `1.2.840.113549.1.1.1` | `RSAES-PKCS1-{keyLength}` | RFC 8017 (deprecated for encryption) |
| `dlies` | DLIES (Discrete Logarithm Integrated Encryption Scheme) | Asymmetric encryption | — | `DLIES-{keyLength}-{hashAlgorithm}` | BSI TR-02102-1 §2.3.3; ISO/IEC 18033-2 |
| `ecies` | ECIES (Elliptic Curve Integrated Encryption Scheme) | Asymmetric encryption | — | `ECIES-{ellipticCurve}-{hashAlgorithm}` | SEC 1; ISO/IEC 18033-2 |

### Standardised and selected KEMs

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `ml-kem-512` | ML-KEM-512 · Kyber-512 | PQC KEM (lattice) — NIST Level 1 | `2.16.840.1.101.3.4.4.1` | `ML-KEM-512` | FIPS 203; SP 800-227 (draft); RFC 9935 (PKIX) |
| `ml-kem-768` | ML-KEM-768 · Kyber-768 | PQC KEM (lattice) — NIST Level 3 | `2.16.840.1.101.3.4.4.2` | `ML-KEM-768` | FIPS 203; SP 800-227 (draft); RFC 9935 (PKIX) |
| `ml-kem-1024` | ML-KEM-1024 · Kyber-1024 | PQC KEM (lattice) — NIST Level 5 | `2.16.840.1.101.3.4.4.3` | `ML-KEM-1024` | FIPS 203; RFC 9935 (PKIX); CNSA 2.0 (NSS mandate Level 5) |
| `hqc-128` | HQC-128 · HQC-1 | PQC KEM (code-based, quasi-cyclic) — NIST Level 1 | — (OID pending FIPS) | `HQC-128` | NIST selection March 2025; FIPS draft expected 2026; HQC spec v2025-08-22 |
| `hqc-192` | HQC-192 · HQC-3 | PQC KEM (code-based, quasi-cyclic) — NIST Level 3 | — | `HQC-192` | NIST selection March 2025; HQC spec v2025-08-22 |
| `hqc-256` | HQC-256 · HQC-5 | PQC KEM (code-based, quasi-cyclic) — NIST Level 5 | — | `HQC-256` | NIST selection March 2025; HQC spec v2025-08-22 |
| `frodokem-640` | FrodoKEM-640 · FrodoKEM-640-AES · FrodoKEM-640-SHAKE | PQC KEM (lattice, conservative) | — | `FrodoKEM-640-*` | FrodoKEM spec; CIRCL library |
| `frodokem-976` | FrodoKEM-976 | PQC KEM (lattice, conservative) | — | `FrodoKEM-976-*` | FrodoKEM spec |
| `frodokem-1344` | FrodoKEM-1344 | PQC KEM (lattice, conservative) | — | `FrodoKEM-1344-*` | FrodoKEM spec |

---

## 7. Digital Signatures (stateless)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `rsassa-pss` | RSASSA-PSS (RSA with Probabilistic Signature Scheme) | Digital signature | `1.2.840.113549.1.1.10` | `RSASSA-PSS-{keyLength}-{hashAlgorithm}` | RFC 8017; FIPS 186-5; SP 800-131A |
| `rsassa-pkcs1` | RSASSA-PKCS1-v1.5 | Digital signature (legacy) | `1.2.840.113549.1.1.5` (SHA-1) · `.11` (SHA-256) · `.12` (SHA-384) · `.13` (SHA-512) · `.14` (SHA-224) | `RSASSA-PKCS1-{keyLength}-{hashAlgorithm}` | RFC 8017; FIPS 186-5; NIST schedule of 2026-12-30: acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033 |
| `ecdsa` | ECDSA (Elliptic Curve Digital Signature Algorithm) | Digital signature | `1.2.840.10045.2.1` (id-ecPublicKey) · `1.2.840.10045.4.3.1` (SHA-224) · `.2` (SHA-256) · `.3` (SHA-384) · `.4` (SHA-512) · `2.16.840.1.101.3.4.3.9` (SHA3-224) · `.10` (SHA3-256) · `.11` (SHA3-384) · `.12` (SHA3-512) | `ECDSA-{ellipticCurve}-{hashAlgorithm}` | FIPS 186-5; SP 800-186; RFC 5758; RFC 5480; NIST CSOR |
| `eddsa` | EdDSA (Edwards-curve Digital Signature Algorithm) | Digital signature | `1.3.101.112` (Ed25519) · `1.3.101.113` (Ed448) | `EdDSA-(Ed25519\|Ed448)` | RFC 8032; FIPS 186-5 |
| `ed25519` | Ed25519 | Digital signature | `1.3.101.112` | `Ed25519` | RFC 8032; FIPS 186-5; NIST schedule of 2026-12-30: deprecated through 2027, disallowed from 2028 |
| `ed448` | Ed448 · Ed448-Goldilocks | Digital signature | `1.3.101.113` | `Ed448` | RFC 8032; FIPS 186-5; NIST schedule of 2026-12-30: acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033 |
| `dsa` | DSA (Digital Signature Algorithm) | Digital signature (deprecated) | `1.2.840.10040.4.1` (key) · `1.2.840.10040.4.3` (SHA-1) · `2.16.840.1.101.3.4.3.1` (SHA-224) · `.2` (SHA-256) | `DSA-{keyLength}-{hashAlgorithm}` | FIPS 186-4 (withdrawn 2023); SP 800-131A (disallowed for signing; legacy use for verification) |
| `sm2` | SM2 (signature scheme) | Digital signature | `1.2.156.10197.1.501` | `SM2-*` | GM/T 0003-2012 |
| `sm9-sig` | SM9 (signature) | Digital signature (pairing-based) | `1.2.156.10197.1.302.1` | `SM9-(SIG\|SIGNATURE)` | GM/T 0044-2016; ISO/IEC 14888-3; pairing-based identity-based signature |
| `sm9-kex` | SM9 (key exchange) | Authenticated key agreement (pairing-based) | `1.2.156.10197.1.302.2` | `SM9-(KEX\|KEYEXCHANGE\|KEY-EXCHANGE\|KEYAGREE\|KEY-AGREE\|KEYAGREEMENT\|KEY-AGREEMENT)` | GM/T 0044-2016; identity-based key exchange |
| `sm9-kem` | SM9 (KEM) | Key encapsulation (pairing-based) | `1.2.156.10197.1.302.3` | `SM9-(KEM\|KEYENCAPSULATION\|KEY-ENCAPSULATION)` | GM/T 0044-2016 |
| `sm9-enc` | SM9 (encryption) | Asymmetric encryption (pairing-based) | `1.2.156.10197.1.302.4` | `SM9-(ENC\|ENCRYPTION\|PKE\|PUBLICKEY-ENCRYPTION\|PUBLIC-KEY-ENCRYPTION)` | GM/T 0044-2016; identity-based encryption |
| `gostr3410` | GOST R 34.10-2001 | Digital signature (deprecated) | `1.2.643.2.2.19` | `GOSTR3410-*` | GOST R 34.10-2001 (superseded by GOST R 34.10-2012) |
| `gostr3410-2012` | GOST R 34.10-2012 | Digital signature | `1.2.643.7.1.1.3.2` (256) · `1.2.643.7.1.1.3.3` (512); public-key `1.2.643.7.1.1.1.1` / `.1.2` | `GOSTR3410-2012-[256\|512]` | RFC 7091; RFC 9215; GOST R 34.10-2012 |

### NIST-standardised post-quantum Signatures

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `ml-dsa-44` | ML-DSA-44 · Dilithium2 | PQC signature (lattice) — NIST Level 2 | `2.16.840.1.101.3.4.3.17` | `ML-DSA-44[-hedged]` | FIPS 204; RFC 9881 (PKIX) |
| `ml-dsa-65` | ML-DSA-65 · Dilithium3 | PQC signature (lattice) — NIST Level 3 | `2.16.840.1.101.3.4.3.18` | `ML-DSA-65[-hedged]` | FIPS 204; RFC 9881 (PKIX) |
| `ml-dsa-87` | ML-DSA-87 · Dilithium5 | PQC signature (lattice) — NIST Level 5 | `2.16.840.1.101.3.4.3.19` | `ML-DSA-87[-hedged]` | FIPS 204; RFC 9881 (PKIX); CNSA 2.0 (NSS mandate Level 5) |
| `slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s · SPHINCS+-SHA2-128s | PQC signature (hash-based stateless) — L1 small | `2.16.840.1.101.3.4.3.20` | `SLH-DSA-SHA2-128s` | FIPS 205 |
| `slh-dsa-sha2-128f` | SLH-DSA-SHA2-128f · SPHINCS+-SHA2-128f | PQC signature (hash-based stateless) — L1 fast | `2.16.840.1.101.3.4.3.21` | `SLH-DSA-SHA2-128f` | FIPS 205 |
| `slh-dsa-sha2-192s` | SLH-DSA-SHA2-192s | PQC signature — L3 small | `2.16.840.1.101.3.4.3.22` | `SLH-DSA-SHA2-192s` | FIPS 205 |
| `slh-dsa-sha2-192f` | SLH-DSA-SHA2-192f | PQC signature — L3 fast | `2.16.840.1.101.3.4.3.23` | `SLH-DSA-SHA2-192f` | FIPS 205 |
| `slh-dsa-sha2-256s` | SLH-DSA-SHA2-256s | PQC signature — L5 small | `2.16.840.1.101.3.4.3.24` | `SLH-DSA-SHA2-256s` | FIPS 205 |
| `slh-dsa-sha2-256f` | SLH-DSA-SHA2-256f | PQC signature — L5 fast | `2.16.840.1.101.3.4.3.25` | `SLH-DSA-SHA2-256f` | FIPS 205 |
| `slh-dsa-shake-128s` | SLH-DSA-SHAKE-128s | PQC signature — L1 small (SHAKE) | `2.16.840.1.101.3.4.3.26` | `SLH-DSA-SHAKE-128s` | FIPS 205 |
| `slh-dsa-shake-128f` | SLH-DSA-SHAKE-128f | PQC signature — L1 fast (SHAKE) | `2.16.840.1.101.3.4.3.27` | `SLH-DSA-SHAKE-128f` | FIPS 205 |
| `slh-dsa-shake-192s` | SLH-DSA-SHAKE-192s | PQC signature — L3 small (SHAKE) | `2.16.840.1.101.3.4.3.28` | `SLH-DSA-SHAKE-192s` | FIPS 205 |
| `slh-dsa-shake-192f` | SLH-DSA-SHAKE-192f | PQC signature — L3 fast (SHAKE) | `2.16.840.1.101.3.4.3.29` | `SLH-DSA-SHAKE-192f` | FIPS 205 |
| `slh-dsa-shake-256s` | SLH-DSA-SHAKE-256s | PQC signature — L5 small (SHAKE) | `2.16.840.1.101.3.4.3.30` | `SLH-DSA-SHAKE-256s` | FIPS 205 |
| `slh-dsa-shake-256f` | SLH-DSA-SHAKE-256f | PQC signature — L5 fast (SHAKE) | `2.16.840.1.101.3.4.3.31` | `SLH-DSA-SHAKE-256f` | FIPS 205 |
| `fn-dsa-512` | FN-DSA-512 · Falcon-512 | PQC signature (lattice/NTRU) — NIST Level 1 | `1.3.9999.3.6` (draft) | `FN-DSA-512` | FIPS 206 in development (no public draft yet); not yet in CycloneDX registry |
| `fn-dsa-1024` | FN-DSA-1024 · Falcon-1024 | PQC signature (lattice/NTRU) — NIST Level 5 | `1.3.9999.3.9` (draft) | `FN-DSA-1024` | FIPS 206 in development (no public draft yet); not yet in CycloneDX registry |
| `hash-ml-dsa-44` | HashML-DSA-44 (pre-hash, with SHA-512) | PQC signature (lattice) — NIST Level 2, pre-hash variant | `2.16.840.1.101.3.4.3.32` | `HashML-DSA-44[-{hashAlgorithm}]` | FIPS 204 §6; id-hash-ml-dsa-44-with-sha512; default hash: SHA-512 |
| `hash-ml-dsa-65` | HashML-DSA-65 (pre-hash, with SHA-512) | PQC signature (lattice) — NIST Level 3, pre-hash variant | `2.16.840.1.101.3.4.3.33` | `HashML-DSA-65[-{hashAlgorithm}]` | FIPS 204 §6; id-hash-ml-dsa-65-with-sha512 |
| `hash-ml-dsa-87` | HashML-DSA-87 (pre-hash, with SHA-512) | PQC signature (lattice) — NIST Level 5, pre-hash variant | `2.16.840.1.101.3.4.3.34` | `HashML-DSA-87[-{hashAlgorithm}]` | FIPS 204 §6; id-hash-ml-dsa-87-with-sha512 |
| `hash-slh-dsa-sha2-128s` | HashSLH-DSA-SHA2-128s | PQC signature — L1 small, pre-hash | `2.16.840.1.101.3.4.3.35` | `HashSLH-DSA-SHA2-128s[-{hashAlgorithm}]` | FIPS 205 §10; default hash: SHA-256 |
| `hash-slh-dsa-sha2-128f` | HashSLH-DSA-SHA2-128f | PQC signature — L1 fast, pre-hash | `2.16.840.1.101.3.4.3.36` | `HashSLH-DSA-SHA2-128f[-{hashAlgorithm}]` | FIPS 205 §10 |
| `hash-slh-dsa-sha2-192s` | HashSLH-DSA-SHA2-192s | PQC signature — L3 small, pre-hash | `2.16.840.1.101.3.4.3.37` | `HashSLH-DSA-SHA2-192s[-{hashAlgorithm}]` | FIPS 205 §10; default hash: SHA-512 |
| `hash-slh-dsa-sha2-192f` | HashSLH-DSA-SHA2-192f | PQC signature — L3 fast, pre-hash | `2.16.840.1.101.3.4.3.38` | `HashSLH-DSA-SHA2-192f[-{hashAlgorithm}]` | FIPS 205 §10 |
| `hash-slh-dsa-sha2-256s` | HashSLH-DSA-SHA2-256s | PQC signature — L5 small, pre-hash | `2.16.840.1.101.3.4.3.39` | `HashSLH-DSA-SHA2-256s[-{hashAlgorithm}]` | FIPS 205 §10 |
| `hash-slh-dsa-sha2-256f` | HashSLH-DSA-SHA2-256f | PQC signature — L5 fast, pre-hash | `2.16.840.1.101.3.4.3.40` | `HashSLH-DSA-SHA2-256f[-{hashAlgorithm}]` | FIPS 205 §10 |
| `hash-slh-dsa-shake-128s` | HashSLH-DSA-SHAKE-128s | PQC signature — L1 small, pre-hash (SHAKE) | `2.16.840.1.101.3.4.3.41` | `HashSLH-DSA-SHAKE-128s[-{hashAlgorithm}]` | FIPS 205 §10; default hash: SHAKE128 |
| `hash-slh-dsa-shake-128f` | HashSLH-DSA-SHAKE-128f | PQC signature — L1 fast, pre-hash (SHAKE) | `2.16.840.1.101.3.4.3.42` | `HashSLH-DSA-SHAKE-128f[-{hashAlgorithm}]` | FIPS 205 §10 |
| `hash-slh-dsa-shake-192s` | HashSLH-DSA-SHAKE-192s | PQC signature — L3 small, pre-hash (SHAKE) | `2.16.840.1.101.3.4.3.43` | `HashSLH-DSA-SHAKE-192s[-{hashAlgorithm}]` | FIPS 205 §10; default hash: SHAKE256 |
| `hash-slh-dsa-shake-192f` | HashSLH-DSA-SHAKE-192f | PQC signature — L3 fast, pre-hash (SHAKE) | `2.16.840.1.101.3.4.3.44` | `HashSLH-DSA-SHAKE-192f[-{hashAlgorithm}]` | FIPS 205 §10 |
| `hash-slh-dsa-shake-256s` | HashSLH-DSA-SHAKE-256s | PQC signature — L5 small, pre-hash (SHAKE) | `2.16.840.1.101.3.4.3.45` | `HashSLH-DSA-SHAKE-256s[-{hashAlgorithm}]` | FIPS 205 §10 |
| `hash-slh-dsa-shake-256f` | HashSLH-DSA-SHAKE-256f | PQC signature — L5 fast, pre-hash (SHAKE) | `2.16.840.1.101.3.4.3.46` | `HashSLH-DSA-SHAKE-256f[-{hashAlgorithm}]` | FIPS 205 §10 |

---

## 8. Digital Signatures (stateful)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `lms` | LMS (Leighton-Micali Signatures) | Stateful hash-based signature | `1.2.840.113549.1.9.16.3.17` | `LMS-{hashAlgorithm}-H{treeHeight}` | RFC 8554; NIST SP 800-208 |
| `lmots` | LMOTS (Leighton-Micali One-Time Signatures) | One-time signature component of LMS | — | `LMOTS-{hashAlgorithm}-W{winternitz}` | RFC 8554; NIST SP 800-208 |
| `xmss` | XMSS (eXtended Merkle Signature Scheme) | Stateful hash-based signature | `0.4.0.127.0.15.1.1.13.0` (arc) | `XMSS-{hashAlgorithm}` | RFC 8391; NIST SP 800-208 |
| `xmss-mt` | XMSS^MT (multi-tree XMSS) | Stateful hash-based signature | — | `XMSSMT-{hashAlgorithm}` | RFC 8391; NIST SP 800-208 |

---

## 9. Key Agreement

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `ecdh` | ECDH (Elliptic Curve Diffie-Hellman) | Key agreement | `1.3.132.1.12` | `ECDH-{ellipticCurve}` | SP 800-56A Rev 3; FIPS 186-5 |
| `x25519` | X25519 (ECDH over Curve25519) | Key agreement | `1.3.101.110` | `ECDH-Curve25519` | RFC 7748; SP 800-186 |
| `x448` | X448 (ECDH over Curve448) | Key agreement | `1.3.101.111` | `ECDH-Curve448` | RFC 7748; SP 800-186 |
| `ffdh` | FFDH (Finite Field Diffie-Hellman) | Key agreement | — | `FFDH-{groupName}` | SP 800-56A Rev 3; RFC 7919 |
| `hpke` | HPKE (Hybrid Public-Key Encryption) | Key agreement + encryption framework | — (IANA ciphersuite registry) | `HPKE-{kem}-{kdf}-{aead}` | RFC 9180; IANA HPKE Parameters |
| `dhkem-p256-hkdf-sha256` | DHKEM(P-256, HKDF-SHA256) | HPKE KEM | KEM ID 0x0010 | `DHKEM(P-256,HKDF-SHA256)` | RFC 9180 §7.1; Nsecret=32B, Nenc=65B, Npk=65B |
| `dhkem-p384-hkdf-sha384` | DHKEM(P-384, HKDF-SHA384) | HPKE KEM | KEM ID 0x0011 | `DHKEM(P-384,HKDF-SHA384)` | RFC 9180 §7.1; Nsecret=48B, Nenc=97B, Npk=97B |
| `dhkem-p521-hkdf-sha512` | DHKEM(P-521, HKDF-SHA512) | HPKE KEM | KEM ID 0x0012 | `DHKEM(P-521,HKDF-SHA512)` | RFC 9180 §7.1; Nsecret=64B, Nenc=133B, Npk=133B |
| `dhkem-x25519-hkdf-sha256` | DHKEM(X25519, HKDF-SHA256) | HPKE KEM | KEM ID 0x0020 | `DHKEM(X25519,HKDF-SHA256)` | RFC 9180 §7.1; Nsecret=32B, Nenc=32B, Npk=32B; most common |
| `dhkem-x448-hkdf-sha512` | DHKEM(X448, HKDF-SHA512) | HPKE KEM | KEM ID 0x0021 | `DHKEM(X448,HKDF-SHA512)` | RFC 9180 §7.1; Nsecret=64B, Nenc=56B, Npk=56B |
| `mqv` | MQV (Menezes-Qu-Vanstone) | Authenticated key agreement | — | `MQV-{ellipticCurve}` | SP 800-56A Rev 3 |
| `bls` | BLS (Boneh-Lynn-Shacham) pairing | Key agreement / signature | — | `BLS-{ellipticCurve}` | IETF draft-irtf-cfrg-bls-signature |
| `ecdaa` | ECDAA (Elliptic Curve Direct Anonymous Attestation) | Anonymous signature, pairing-based | — | `ECDAA[-{ellipticCurve}]` | TCG TPM 2.0 library specification (TPM_ALG_ECDAA, 0x001A); ISO/IEC 11889; curves BN-P256, BN-P638 |
| `spake2` | SPAKE2 | Password-authenticated key exchange | — | `SPAKE2[-{group}][-{hashAlgorithm}][-{kdf}][-{mac}]` | RFC 9382 (SPAKE2+); Abdalla & Pointcheval 2005; augmented variant: SPAKE2+ |
| `spake2plus` | SPAKE2+ | Password-authenticated key exchange (augmented) | — | `SPAKE2+[-{group}][-{hashAlgorithm}][-{kdf}][-{mac}]` | RFC 9382; server stores verifier, not password; used in Apple Homekit pairing |
| `opaque-3dh` | OPAQUE-3DH | Password-authenticated key exchange (asymmetric PAKE) | — | `OPAQUE-3DH[-{group}][-{hashAlgorithm}][-{ksf}][-{kdf}][-{mac}]` | IETF draft-irtf-cfrg-opaque; Jarecki et al. 2018; strong security against pre-computation attacks |
| `mls` | MLS (Messaging Layer Security) | Secure group messaging protocol | — | `MLS-*` | RFC 9420; uses HPKE, AES-GCM, HMAC-SHA-256 internally |
| `srtp` | SRTP (Secure Real-time Transport Protocol) | Authenticated encryption for media | — | `SRTP-*` | RFC 3711; BSI TR-02102-1 §3.6; uses AES-CTR + HMAC-SHA-1 or AES-GCM |

---

## 10. Elliptic Curves and named Groups

> Named curves and groups as first-class catalogue entries, grouped by structural family
> (mirrors the `curve/*` taxonomy sub-branches and SP 800-186 §2). The registry’s exhaustive,
> machine-readable list is [`cr-ecc-curves.yaml`](ae-pattern-validator/src/main/resources/registry/cr-ecc-curves.yaml).
>
> **CycloneDX curve catalogue (ingested 2026-10-04).** Every named curve of the CycloneDX
> `cryptography-defs.json` `ellipticCurves` section (246 names, 99 with OIDs; upstream commit
> `24d7698`, 2026-08-15) resolves in the registry: curves with an OID are listed individually
> below (SECG, ANSI X9.62, WTLS, Brainpool, GOST, ANSSI, NIST binary); SECG/X9.62/X9.63 synonyms of
> NIST curves (`secp256r1`, `prime256v1`, `ansip384r1`, `sect233k1`, ...) are deprecated redirects
> to the `P-`/`K-`/`B-` names and appear in the *Name* column of the NIST rows; research and vendor
> curves without an OID (BN, BLS, NUMS, BADA55, Pasta, SafeCurves candidates, ...) are summarised
> per family in **group rows** here while the registry holds one entry per curve. Seventeen upstream
> names are not representable as pattern tokens (seven Oakley/IKE group descriptions with spaces,
> ten MNT example curves, eight of them with a slash) and are excluded — see
> `cryptographic-registry-inconsistencies.md`.

### 10.1 Weierstrass Curves (prime field)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `p-192` | P-192 · secp192r1 · prime192v1 | Elliptic curve (legacy, disallowed) | `1.2.840.10045.3.1.1` | `ECDH-P-192` / `ECDSA-P-192-*` | SP 800-131A (disallowed for new use; legacy use for processing only) |
| `p-224` | P-224 · secp224r1 · ansip224r1 · wtls12 (own OID) | Elliptic curve (deprecated) | `1.3.132.0.33` | `ECDH-P-224` / `ECDSA-P-224-*` | FIPS 186-5; SP 800-186; NIST schedule of 2026-12-30: deprecated through 2027, disallowed from 2028 |
| `p-256` | P-256 · secp256r1 · prime256v1 | Elliptic curve | `1.2.840.10045.3.1.7` | `ECDH-P-256` / `ECDSA-P-256-*` | FIPS 186-5; SP 800-186; NIST schedule of 2026-12-30: deprecated through 2027, disallowed from 2028 |
| `p-384` | P-384 · secp384r1 · ansip384r1 | Elliptic curve | `1.3.132.0.34` | `ECDH-P-384` / `ECDSA-P-384-*` | FIPS 186-5; SP 800-186; NIST schedule of 2026-12-30: acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033 |
| `p-521` | P-521 · secp521r1 · ansip521r1 | Elliptic curve | `1.3.132.0.35` | `ECDH-P-521` / `ECDSA-P-521-*` | FIPS 186-5; SP 800-186; NIST schedule of 2026-12-30: acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033 |
| `secp256k1` | secp256k1 · ansip256k1 (Bitcoin curve) | Elliptic curve | `1.3.132.0.10` | `ECDSA-secp256k1-*` | SEC 2; not NIST-approved |
| `brainpoolp256r1` | brainpoolP256r1 | Elliptic curve | `1.3.36.3.3.2.8.1.1.7` | `ECDH-brainpoolP256r1` | RFC 5639; BSI TR-02102-1 |
| `brainpoolp384r1` | brainpoolP384r1 | Elliptic curve | `1.3.36.3.3.2.8.1.1.11` | `ECDH-brainpoolP384r1` | RFC 5639; BSI TR-02102-1 |
| `brainpoolp512r1` | brainpoolP512r1 | Elliptic curve | `1.3.36.3.3.2.8.1.1.13` | `ECDH-brainpoolP512r1` | RFC 5639; BSI TR-02102-1 |
| `sm2-curve` | SM2 curve | Elliptic curve | `1.2.156.10197.1.301` | `SM2-*` | GM/T 0003-2012 |
| `w-25519` | W-25519 · Weierstrass form of Curve25519 | Elliptic curve (alt. representation) | — | — | SP 800-186 (not for ECDSA/EdDSA directly) |
| `w-448` | W-448 · Weierstrass form of Curve448 | Elliptic curve (alt. representation) | — | — | SP 800-186 (not for ECDSA/EdDSA directly) |
| `brainpoolp160r1` | brainpoolP160r1 | Elliptic curve (legacy, <128-bit) | `1.3.36.3.3.2.8.1.1.1` | — | RFC 5639 |
| `brainpoolp192r1` | brainpoolP192r1 | Elliptic curve (legacy, <128-bit) | `1.3.36.3.3.2.8.1.1.3` | — | RFC 5639 |
| `brainpoolp224r1` | brainpoolP224r1 | Elliptic curve (112-bit) | `1.3.36.3.3.2.8.1.1.5` | — | RFC 5639 |
| `brainpoolp320r1` | brainpoolP320r1 | Elliptic curve | `1.3.36.3.3.2.8.1.1.9` | — | RFC 5639 |
| `brainpoolp160t1` | brainpoolP160t1 · twisted | Elliptic curve (legacy, <128-bit) | `1.3.36.3.3.2.8.1.1.2` | — | RFC 5639 |
| `brainpoolp192t1` | brainpoolP192t1 · twisted | Elliptic curve (legacy, <128-bit) | `1.3.36.3.3.2.8.1.1.4` | — | RFC 5639 |
| `brainpoolp224t1` | brainpoolP224t1 · twisted | Elliptic curve (legacy, <128-bit) | `1.3.36.3.3.2.8.1.1.6` | — | RFC 5639 |
| `brainpoolp256t1` | brainpoolP256t1 · twisted | Elliptic curve | `1.3.36.3.3.2.8.1.1.8` | — | RFC 5639 |
| `brainpoolp320t1` | brainpoolP320t1 · twisted | Elliptic curve | `1.3.36.3.3.2.8.1.1.10` | — | RFC 5639 |
| `brainpoolp384t1` | brainpoolP384t1 · twisted | Elliptic curve | `1.3.36.3.3.2.8.1.1.12` | — | RFC 5639 |
| `brainpoolp512t1` | brainpoolP512t1 · twisted | Elliptic curve | `1.3.36.3.3.2.8.1.1.14` | — | RFC 5639 |
| `gost-2001-cryptopro-a` | id-GostR3410-2001-CryptoPro-A-ParamSet | GOST elliptic curve (256-bit param set) | `1.2.643.2.2.35.1` | — | RFC 4357; RFC 9215 |
| `gost-2001-cryptopro-b` | id-GostR3410-2001-CryptoPro-B-ParamSet | GOST elliptic curve (256-bit param set) | `1.2.643.2.2.35.2` | — | RFC 4357; RFC 9215 |
| `gost-2001-cryptopro-c` | id-GostR3410-2001-CryptoPro-C-ParamSet | GOST elliptic curve (256-bit param set) | `1.2.643.2.2.35.3` | — | RFC 4357; RFC 9215 |
| `gost-2001-cryptopro-xcha` | id-GostR3410-2001-CryptoPro-XchA-ParamSet | GOST elliptic curve (256-bit, key-exchange set) | `1.2.643.2.2.36.0` | — | RFC 4357 |
| `gost-2001-cryptopro-xchb` | id-GostR3410-2001-CryptoPro-XchB-ParamSet | GOST elliptic curve (256-bit, key-exchange set) | `1.2.643.2.2.36.1` | — | RFC 4357 |
| `gost-2012-256-b` | id-tc26-gost-3410-2012-256-paramSetB | GOST elliptic curve (256-bit param set) | `1.2.643.7.1.2.1.1.2` | — | RFC 9215 |
| `gost-2012-256-c` | id-tc26-gost-3410-2012-256-paramSetC | GOST elliptic curve (256-bit param set) | `1.2.643.7.1.2.1.1.3` | — | RFC 9215 |
| `gost-2012-256-d` | id-tc26-gost-3410-2012-256-paramSetD | GOST elliptic curve (256-bit param set) | `1.2.643.7.1.2.1.1.4` | — | RFC 9215 |
| `gost-2012-512-a` | id-tc26-gost-3410-2012-512-paramSetA | GOST elliptic curve (512-bit param set) | `1.2.643.7.1.2.1.2.1` | — | RFC 7836; RFC 9215 |
| `gost-2012-512-b` | id-tc26-gost-3410-2012-512-paramSetB | GOST elliptic curve (512-bit param set) | `1.2.643.7.1.2.1.2.2` | — | RFC 7836; RFC 9215 |
| `frp256v1` | FRP256v1 | Elliptic curve (ANSSI, 256-bit) | `1.2.250.1.223.101.256.1` | `FRP256v1` | ANSSI (Journal officiel, 21 Nov 2011); BouncyCastle ANSSIObjectIdentifiers |
| `secp192k1` | secp192k1 · ansip192k1 | Elliptic curve (SECG Koblitz, 192-bit) | `1.3.132.0.31` | `secp192k1` | SEC 2 v2.0 |
| `secp224k1` | secp224k1 · ansip224k1 | Elliptic curve (SECG Koblitz, 224-bit) | `1.3.132.0.32` | `secp224k1` | SEC 2 v2.0 |
| `secp112r1` | secp112r1 · wtls6 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.6` | `secp112r1` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `secp112r2` | secp112r2 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.7` | `secp112r2` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `secp128r1` | secp128r1 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.28` | `secp128r1` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `secp128r2` | secp128r2 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.29` | `secp128r2` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `secp160k1` | secp160k1 · ansip160k1 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.9` | `secp160k1` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `secp160r1` | secp160r1 · ansip160r1 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.8` | `secp160r1` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `secp160r2` | secp160r2 · ansip160r2 · wtls7 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.30` | `secp160r2` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `prime192v2` | prime192v2 | Elliptic curve (ANSI X9.62 example curve, prime field) | `1.2.840.10045.3.1.2` | `prime192v2` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `prime192v3` | prime192v3 | Elliptic curve (ANSI X9.62 example curve, prime field) | `1.2.840.10045.3.1.3` | `prime192v3` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `prime239v1` | prime239v1 | Elliptic curve (ANSI X9.62 example curve, prime field) | `1.2.840.10045.3.1.4` | `prime239v1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `prime239v2` | prime239v2 | Elliptic curve (ANSI X9.62 example curve, prime field) | `1.2.840.10045.3.1.5` | `prime239v2` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `prime239v3` | prime239v3 | Elliptic curve (ANSI X9.62 example curve, prime field) | `1.2.840.10045.3.1.6` | `prime239v3` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `wtls6` | wap-wsg-idm-ecid-wtls6 · wtls6 | Elliptic curve (WTLS, withdrawn; 112-bit prime; same parameters as secp112r1) | `2.23.43.1.4.6` | `wap-wsg-idm-ecid-wtls6` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls7` | wap-wsg-idm-ecid-wtls7 · wtls7 | Elliptic curve (WTLS, withdrawn; 160-bit prime; same parameters as secp160r2) | `2.23.43.1.4.7` | `wap-wsg-idm-ecid-wtls7` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls8` | wap-wsg-idm-ecid-wtls8 · wtls8 | Elliptic curve (WTLS, withdrawn; 112-bit prime) | `2.23.43.1.4.8` | `wap-wsg-idm-ecid-wtls8` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls9` | wap-wsg-idm-ecid-wtls9 · wtls9 | Elliptic curve (WTLS, withdrawn; 160-bit prime) | `2.23.43.1.4.9` | `wap-wsg-idm-ecid-wtls9` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls12` | wap-wsg-idm-ecid-wtls12 · wtls12 | Elliptic curve (WTLS, withdrawn; 224-bit prime) | `2.23.43.1.4.12` | `wap-wsg-idm-ecid-wtls12` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `gost256` | gost256 (generic) | Elliptic curve (GOST R 34.10, 256-bit; no parameter set) | — | `gost256` | CycloneDX generic name; see the id-GostR3410-2001-* / id-tc26-*-256-* rows |
| `gost512` | gost512 (generic) | Elliptic curve (GOST R 34.10-2012, 512-bit; no parameter set) | — | `gost512` | CycloneDX generic name; see the id-tc26-*-512-* rows |
| `nums-weierstrass` | NUMS numsp256d1 · numsp384d1 · numsp512d1 · w-254-mont · w-255-mers · w-256-mont · w-382-mont · w-383-mers · w-384-mont · w-510-mont · w-511-mers · w-512-mont (12 curves) | Elliptic curves (research, Weierstrass form) | — | one registry entry per curve | Black, Bos, Costello, Longa, Naehrig — eprint 2014/130; draft-black-numscurves (expired) |
| `bada55` | BADA55-R-256 · BADA55-VPR-224 · BADA55-VPR2-224 · BADA55-VR-224 · BADA55-VR-256 · BADA55-VR-384 (6 curves) | Elliptic curves (deliberately manipulated demonstration curves — not for use) | — | one registry entry per curve | Bernstein et al., 'How to manipulate curve standards' (2015) |
| `pasta-tweedle` | Pallas · Vesta · Tweedledee · Tweedledum | Elliptic curves (Zcash Halo / Halo 2 cycles) | — | one registry entry per curve | Zcash Halo 2 'Pasta' and Halo 'Tweedle' cycles |
| `tom-curves` | Tom-256 · Tom-384 · Tom-521 | Elliptic curves (research; provenance not documented upstream) | — | one registry entry per curve | CycloneDX curve catalogue, group *other* |
| `ssc-curves` | ssc-160 · ssc-192 · ssc-224 · ssc-256 · ssc-288 · ssc-320 · ssc-384 · ssc-512 (8 curves) | Elliptic curves (research; provenance not documented upstream) | — | one registry entry per curve | CycloneDX curve catalogue, group *other* |
| `bernstein-lange-weierstrass` | Curve1174 · Curve22103 · Curve4417 · Curve67254 | Elliptic curves (research; Weierstrass form per the CycloneDX catalogue) | — | one registry entry per curve | Bernstein–Lange curve families; CycloneDX curve catalogue |

### 10.2 Binary Curves (deprecated in SP 800-186)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `k-163` | K-163 · sect163k1 · ansit163k1 · wtls3 (own OID) | Elliptic curve (binary, legacy-use only) | `1.3.132.0.1` | `K-163` | SP 800-186 §3.3.1 — K-163 legacy-use only; SEC 2 v2.0 |
| `b-163` | B-163 · sect163r2 · ansit163r2 | Elliptic curve (binary, legacy-use only) | `1.3.132.0.15` | `B-163` | SP 800-186 §3.3.2 — B-163 legacy-use only; SEC 2 v2.0 |
| `k-233` | K-233 · sect233k1 · ansit233k1 · wtls10 (own OID) · Koblitz, GF(2^233) | Elliptic curve (binary, deprecated) | `1.3.132.0.26` | — | SP 800-186 §3.3.1 (deprecated) |
| `k-283` | K-283 · sect283k1 · ansit283k1 · Koblitz, GF(2^283) | Elliptic curve (binary, deprecated) | `1.3.132.0.16` | — | SP 800-186 §3.3.1 (deprecated) |
| `k-409` | K-409 · sect409k1 · ansit409k1 · Koblitz, GF(2^409) | Elliptic curve (binary, deprecated) | `1.3.132.0.36` | — | SP 800-186 §3.3.1 (deprecated) |
| `k-571` | K-571 · sect571k1 · ansit571k1 · Koblitz, GF(2^571) | Elliptic curve (binary, deprecated) | `1.3.132.0.38` | — | SP 800-186 §3.3.1 (deprecated) |
| `b-233` | B-233 · sect233r1 · ansit233r1 · wtls11 (own OID) · pseudorandom binary, GF(2^233) | Elliptic curve (binary, deprecated) | `1.3.132.0.27` | — | SP 800-186 §3.3.2 (deprecated) |
| `b-283` | B-283 · sect283r1 · ansit283r1 · pseudorandom binary, GF(2^283) | Elliptic curve (binary, deprecated) | `1.3.132.0.17` | — | SP 800-186 §3.3.2 (deprecated) |
| `b-409` | B-409 · sect409r1 · ansit409r1 · pseudorandom binary, GF(2^409) | Elliptic curve (binary, deprecated) | `1.3.132.0.37` | — | SP 800-186 §3.3.2 (deprecated) |
| `b-571` | B-571 · sect571r1 · ansit571r1 · pseudorandom binary, GF(2^571) | Elliptic curve (binary, deprecated) | `1.3.132.0.39` | — | SP 800-186 §3.3.2 (deprecated) |
| `sect163r1` | sect163r1 · ansit163r1 | Elliptic curve (SECG binary, GF(2^163)) | `1.3.132.0.2` | `sect163r1` | SEC 2 v2.0 |
| `sect239k1` | sect239k1 · ansit239k1 | Elliptic curve (SECG Koblitz binary, GF(2^239)) | `1.3.132.0.3` | `sect239k1` | SEC 2 v2.0 |
| `sect113r1` | sect113r1 · wtls4 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.4` | `sect113r1` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `sect113r2` | sect113r2 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.5` | `sect113r2` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `sect131r1` | sect131r1 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.22` | `sect131r1` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `sect131r2` | sect131r2 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.23` | `sect131r2` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `sect193r1` | sect193r1 · ansit193r1 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.24` | `sect193r1` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `sect193r2` | sect193r2 · ansit193r2 | Elliptic curve (SEC 2 v1.0 only; withdrawn, below 112-bit security) | `1.3.132.0.25` | `sect193r2` | SEC 2 v1.0 (2000); dropped in SEC 2 v2.0; OpenSSL objects.txt |
| `c2onb191v4` | c2onb191v4 | Elliptic curve (ANSI X9.62 example curve, GF(2^191), optimal normal basis) | `1.2.840.10045.3.0.8` | `c2onb191v4` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2onb191v5` | c2onb191v5 | Elliptic curve (ANSI X9.62 example curve, GF(2^191), optimal normal basis) | `1.2.840.10045.3.0.9` | `c2onb191v5` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2onb239v4` | c2onb239v4 | Elliptic curve (ANSI X9.62 example curve, GF(2^239), optimal normal basis) | `1.2.840.10045.3.0.14` | `c2onb239v4` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2onb239v5` | c2onb239v5 | Elliptic curve (ANSI X9.62 example curve, GF(2^239), optimal normal basis) | `1.2.840.10045.3.0.15` | `c2onb239v5` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2pnb163v1` | c2pnb163v1 · wtls5 | Elliptic curve (ANSI X9.62 example curve, GF(2^163), pentanomial basis) | `1.2.840.10045.3.0.1` | `c2pnb163v1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2pnb163v2` | c2pnb163v2 | Elliptic curve (ANSI X9.62 example curve, GF(2^163), pentanomial basis) | `1.2.840.10045.3.0.2` | `c2pnb163v2` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2pnb163v3` | c2pnb163v3 | Elliptic curve (ANSI X9.62 example curve, GF(2^163), pentanomial basis) | `1.2.840.10045.3.0.3` | `c2pnb163v3` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2pnb176w1` | c2pnb176w1 | Elliptic curve (ANSI X9.62 example curve, GF(2^176), pentanomial basis) | `1.2.840.10045.3.0.4` | `c2pnb176w1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2pnb208w1` | c2pnb208w1 | Elliptic curve (ANSI X9.62 example curve, GF(2^208), pentanomial basis) | `1.2.840.10045.3.0.10` | `c2pnb208w1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2pnb272w1` | c2pnb272w1 | Elliptic curve (ANSI X9.62 example curve, GF(2^272), pentanomial basis) | `1.2.840.10045.3.0.16` | `c2pnb272w1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2pnb304w1` | c2pnb304w1 | Elliptic curve (ANSI X9.62 example curve, GF(2^304), pentanomial basis) | `1.2.840.10045.3.0.17` | `c2pnb304w1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2pnb368w1` | c2pnb368w1 | Elliptic curve (ANSI X9.62 example curve, GF(2^368), pentanomial basis) | `1.2.840.10045.3.0.19` | `c2pnb368w1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2tnb191v1` | c2tnb191v1 | Elliptic curve (ANSI X9.62 example curve, GF(2^191), trinomial basis) | `1.2.840.10045.3.0.5` | `c2tnb191v1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2tnb191v2` | c2tnb191v2 | Elliptic curve (ANSI X9.62 example curve, GF(2^191), trinomial basis) | `1.2.840.10045.3.0.6` | `c2tnb191v2` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2tnb191v3` | c2tnb191v3 | Elliptic curve (ANSI X9.62 example curve, GF(2^191), trinomial basis) | `1.2.840.10045.3.0.7` | `c2tnb191v3` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2tnb239v1` | c2tnb239v1 | Elliptic curve (ANSI X9.62 example curve, GF(2^239), trinomial basis) | `1.2.840.10045.3.0.11` | `c2tnb239v1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2tnb239v2` | c2tnb239v2 | Elliptic curve (ANSI X9.62 example curve, GF(2^239), trinomial basis) | `1.2.840.10045.3.0.12` | `c2tnb239v2` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2tnb239v3` | c2tnb239v3 | Elliptic curve (ANSI X9.62 example curve, GF(2^239), trinomial basis) | `1.2.840.10045.3.0.13` | `c2tnb239v3` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2tnb359v1` | c2tnb359v1 | Elliptic curve (ANSI X9.62 example curve, GF(2^359), trinomial basis) | `1.2.840.10045.3.0.18` | `c2tnb359v1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `c2tnb431r1` | c2tnb431r1 | Elliptic curve (ANSI X9.62 example curve, GF(2^431), trinomial basis) | `1.2.840.10045.3.0.20` | `c2tnb431r1` | ANSI X9.62-1998 Annex J (informative); BouncyCastle X962NamedCurves |
| `wtls1` | wap-wsg-idm-ecid-wtls1 · wtls1 | Elliptic curve (WTLS, withdrawn; binary GF(2^113)) | `2.23.43.1.4.1` | `wap-wsg-idm-ecid-wtls1` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls3` | wap-wsg-idm-ecid-wtls3 · wtls3 | Elliptic curve (WTLS, withdrawn; binary GF(2^163); same parameters as sect163k1 / K-163) | `2.23.43.1.4.3` | `wap-wsg-idm-ecid-wtls3` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls4` | wap-wsg-idm-ecid-wtls4 · wtls4 | Elliptic curve (WTLS, withdrawn; binary GF(2^113); same parameters as sect113r1) | `2.23.43.1.4.4` | `wap-wsg-idm-ecid-wtls4` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls5` | wap-wsg-idm-ecid-wtls5 · wtls5 | Elliptic curve (WTLS, withdrawn; binary GF(2^163); same parameters as c2pnb163v1) | `2.23.43.1.4.5` | `wap-wsg-idm-ecid-wtls5` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls10` | wap-wsg-idm-ecid-wtls10 · wtls10 | Elliptic curve (WTLS, withdrawn; binary GF(2^233); same parameters as sect233k1 / K-233) | `2.23.43.1.4.10` | `wap-wsg-idm-ecid-wtls10` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |
| `wtls11` | wap-wsg-idm-ecid-wtls11 · wtls11 | Elliptic curve (WTLS, withdrawn; binary GF(2^233); same parameters as sect233r1 / B-233) | `2.23.43.1.4.11` | `wap-wsg-idm-ecid-wtls11` | WAP-261-WTLS-20010406-a; OpenSSL ec_curve.c |

### 10.3 Montgomery Curves

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `curve25519` | Curve25519 (Montgomery) | Elliptic curve | `1.3.101.110` | `ECDH-Curve25519` | RFC 7748; SP 800-186 |
| `curve448` | Curve448 · Curve448-Goldilocks (Montgomery) | Elliptic curve | `1.3.101.111` | `ECDH-Curve448` | RFC 7748; SP 800-186 |
| `montgomery-research` | M-221 · M-383 · M-511 · Curve383187 | Elliptic curves (research, Montgomery form) | — | one registry entry per curve | Bernstein–Lange SafeCurves candidates; CycloneDX curve catalogue |

### 10.4 Twisted Edwards Curves

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `ed25519-curve` | Ed25519 (Edwards) | Elliptic curve (signature) | `1.3.101.112` | `Ed25519` | RFC 8032 |
| `ed448-curve` | Ed448 (Edwards) · Ed448-Goldilocks | Elliptic curve (signature) | `1.3.101.113` | `Ed448` | RFC 8032 |
| `e448` | E448 · untwisted Edwards, isogenous to Edwards448 | Elliptic curve (alt. representation) | — | — | SP 800-186 (not for EdDSA directly) |
| `gost-2012-256-a` | id-tc26-gost-3410-2012-256-paramSetA · twisted Edwards | GOST elliptic curve (256-bit param set) | `1.2.643.7.1.2.1.1.1` | — | RFC 7836; RFC 9215 |
| `gost-2012-512-c` | id-tc26-gost-3410-2012-512-paramSetC · twisted Edwards | GOST elliptic curve (512-bit param set) | `1.2.643.7.1.2.1.2.3` | — | RFC 7836; RFC 9215 |
| `bandersnatch` | Bandersnatch | Elliptic curve (twisted Edwards over the BLS12-381 scalar field) | — | `Bandersnatch` | Ethereum research (2021) |
| `jubjub` | JubJub | Elliptic curve (twisted Edwards over the BLS12-381 scalar field) | — | `JubJub` | Zcash Sapling |
| `fourq` | FourQ | Elliptic curve (twisted Edwards, Microsoft) | — | `FourQ` | Costello, Longa 2015 |
| `curve41417` | Curve41417 | Elliptic curve (Edwards) | — | `Curve41417` | Bernstein, Chuengsatiansup, Lange 2014 |
| `mdc201601` | MDC201601 (Million Dollar Curve) | Elliptic curve (Edwards) | — | `MDC201601` | Million Dollar Curve (2016) |
| `e-curves` | E-222 · E-382 · E-521 | Elliptic curves (Edwards; SafeCurves candidates) | — | one registry entry per curve | Bernstein–Lange SafeCurves |
| `nums-edwards` | NUMS numsp256t1 · numsp384t1 · numsp512t1 · ed-254-mont · ed-255-mers · ed-256-mont · ed-382-mont · ed-383-mers · ed-384-mont · ed-510-mont · ed-511-mers · ed-512-mont (12 curves) | Elliptic curves (research, twisted Edwards form) | — | one registry entry per curve | eprint 2014/130; draft-black-numscurves (expired) |

### 10.5 Pairing-friendly Curves

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `bls12-381` | BLS12-381 | Pairing-friendly elliptic curve | — | `BLS-BLS12-381` | IETF draft-irtf-cfrg-bls-signature |
| `bn-p256` | BN-P256 · Barreto-Naehrig, pairing | Pairing-friendly elliptic curve | — | — | TCG Algorithm Registry (ECDAA) |
| `bn-p638` | BN-P638 · Barreto-Naehrig, pairing | Pairing-friendly elliptic curve | — | — | TCG Algorithm Registry (ECDAA) |
| `bls-family` | BLS12-377 · BLS12-446 · BLS12-455 · BLS12-638 · BLS24-477 | Pairing-friendly elliptic curves (Barreto-Lynn-Scott) | — | one registry entry per curve | Zexe (eprint 2018/962); RELIC toolkit |
| `bn-family` | bn158 · bn190 · bn222 · bn254 · bn286 · bn318 · bn350 · bn382 · bn414 · bn446 · bn478 · bn510 · bn542 · bn574 · bn606 · bn638 (16 curves) | Pairing-friendly elliptic curves (Barreto-Naehrig) | — | one registry entry per curve | Pereira, Simplício, Naehrig, Barreto — eprint 2010/429 |
| `fp-bn-family` | Fp224BN · Fp254BNa · Fp254BNb · Fp254n2BNa · Fp256BN · Fp384BN · Fp512BN | Pairing-friendly elliptic curves (Barreto-Naehrig, Fp-naming) | — | one registry entry per curve | CycloneDX curve catalogue, group *other* |

### 10.6 Prime-order Group Abstractions

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `ristretto255` | ristretto255 (Curve25519, cofactor-1 abstraction) | Elliptic curve group | — | — | draft-irtf-cfrg-ristretto255-decaf448 |
| `decaf448` | decaf448 (Curve448, cofactor-1 abstraction) | Elliptic curve group | — | — | draft-irtf-cfrg-ristretto255-decaf448 |

### 10.7 Finite-field Groups (FFDHE)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `ffdhe2048` | ffdhe2048 (RFC 7919 DH group) | Finite-field group | — | `FFDH-ffdhe2048` | RFC 7919; SP 800-56A |
| `ffdhe3072` | ffdhe3072 | Finite-field group | — | `FFDH-ffdhe3072` | RFC 7919 |
| `ffdhe4096` | ffdhe4096 | Finite-field group | — | `FFDH-ffdhe4096` | RFC 7919 |
| `ffdhe6144` | ffdhe6144 | Finite-field group | — | `FFDH-ffdhe6144` | RFC 7919 |
| `ffdhe8192` | ffdhe8192 | Finite-field group | — | `FFDH-ffdhe8192` | RFC 7919 |

---
## 11. Key Derivation Functions

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `hkdf` | HKDF (HMAC-based Key Derivation Function) | Key derivation function | — | `HKDF-{hashAlgorithm}` | RFC 5869; SP 800-56C Rev 2 |
| `sp800-108` | SP 800-108 KDF (counter / feedback / pipeline) | Key derivation function | — | `SP800-108-{mode}-{prf}` | NIST SP 800-108 Rev 1 |
| `sp800-56c` | SP 800-56C KDF (one-step / two-step) | Key derivation function | — | `SP800-56C-{mode}-{hashAlgorithm}` | NIST SP 800-56C Rev 2 |
| `ansi-x9-42` | ANSI X9.42 KDF | Key derivation function | — | `ANSI-KDF-X9.42-{hashAlgorithm}` | ANSI X9.42; SP 800-56A |
| `ansi-x9-63` | ANSI X9.63 KDF | Key derivation function | — | `ANSI-KDF-X9.63-{hashAlgorithm}` | ANSI X9.63; SEC 1 |
| `ssl-prf-30` | SSL 3.0 PRF (disallowed) | Protocol-specific KDF | — | `SSL30-PRF` | RFC 6101; protocol disallowed per RFC 7568 |
| `tls-prf-10` | TLS 1.0/1.1 PRF (disallowed) | Protocol-specific KDF | — | `TLS10-PRF` | RFC 2246/4346; MD5+SHA-1 based; disallowed per RFC 8996, SP 800-131A Rev 2 |
| `tls-prf-12` | TLS 1.2 PRF | Protocol-specific KDF | — | `TLS12-PRF-{hashAlgorithm}` | RFC 5246 |
| `tls-kdf-13` | TLS 1.3 HKDF | Protocol-specific KDF | — | `TLS13-HKDF-{hashAlgorithm}` | RFC 8446 |
| `ikev2-prf` | IKEv2 PRF | Protocol-specific KDF | — | `IKEv2-PRF-{hashAlgorithm}` | RFC 7296 |
| `ssh-kdf` | SSH Key Derivation | Protocol-specific KDF | — | `SSH-KDF-{hashAlgorithm}` | RFC 4253 |
| `catkdf` | CatKDF (Concatenation KDF) | Hybrid key derivation | — | `CatKDF[-{mac}]` | BSI TR-02102-1 §2.2; SP 800-56C; recommended for hybrid PQC key combination |
| `keycombine` | KeyCombine | Key combination function | — | `KeyCombine` | BSI TR-02102-1 §2.2; SP 800-56C §4.6.1 Eq.9 + §4.6.2 Eq.15 |

---

## 12. Password-based Key Derivation and Password Hashing

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `pbkdf1` | PBKDF1 | Password-based KDF (deprecated) | `1.2.840.113549.1.5.3` | `PBKDF1-{hashAlgorithm}` | RFC 8018 (deprecated) |
| `pbkdf2` | PBKDF2 | Password-based KDF | `1.2.840.113549.1.5.12` | `PBKDF2-{hashAlgorithm}` | RFC 8018; NIST SP 800-132 |
| `bcrypt` | bcrypt | Password hashing function | — | `bcrypt-{cost}` | Provos & Mazières 1999 |
| `scrypt` | scrypt | Memory-hard password hashing | `1.3.6.1.4.1.11591.4.11` | `scrypt-{N}-{r}-{p}` | RFC 7914; NIST SP 800-132 |
| `argon2i` | Argon2i | Memory-hard password hashing (data-independent) | `1.3.6.1.4.1.31591.2.1.2` | `Argon2i-*` | RFC 9106; PHC winner 2015 |
| `argon2d` | Argon2d | Memory-hard password hashing (data-dependent) | `1.3.6.1.4.1.31591.2.1.1` | `Argon2d-*` | RFC 9106 |
| `argon2id` | Argon2id | Memory-hard password hashing (hybrid) | `1.3.6.1.4.1.31591.2.1.3` | `Argon2id-*` | RFC 9106; recommended variant |
| `yescrypt` | yescrypt | Memory-hard password hashing | — | `yescrypt-*` | UNIX /etc/shadow; Linux PAM |

---

## 13. PQC Candidates and historical Algorithms

### Non-standardised Key Encapsulation

The following were NIST Round 3 candidates. None were selected for standardisation by NIST (as of 2026), but they remain relevant as reference designs and are present in liboqs / Open Quantum Safe implementations.

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `classic-mceliece-348864` | Classic McEliece 348864 | PQC KEM (code-based, Goppa) — NIST Level 1 | — | `ClassicMcEliece-348864[f]` | Round 3 finalist; not selected Round 4 (NIST IR 8545); Niederreiter + binary Goppa codes; ISO/IEC 18033-2 parallel effort |
| `classic-mceliece-460896` | Classic McEliece 460896 | PQC KEM (code-based, Goppa) — NIST Level 3 (meets ≥ Category 2) | — | `ClassicMcEliece-460896[f]` | Round 3 finalist; not selected Round 4; NIST IR 8545 notes independent estimates suggest Category 2 security, not Category 3 |
| `classic-mceliece-6688128` | Classic McEliece 6688128 | PQC KEM (code-based, Goppa) — NIST Level 5 | — | `ClassicMcEliece-6688128[f]` | Round 3 finalist; not selected Round 4; pk >1 MB |
| `classic-mceliece-6960119` | Classic McEliece 6960119 | PQC KEM (code-based, Goppa) — NIST Level 5 | — | `ClassicMcEliece-6960119[f]` | Round 3 finalist; not selected Round 4; pk >1 MB |
| `classic-mceliece-8192128` | Classic McEliece 8192128 | PQC KEM (code-based, Goppa) — NIST Level 5 | — | `ClassicMcEliece-8192128[f]` | Round 3 finalist; not selected Round 4; pk >1 MB |
| `bike-l1` | BIKE Level 1 | PQC KEM (code-based, quasi-cyclic MDPC) — NIST Level 1 | — | `BIKE-L1` | Round 3 alternate; not selected Round 4 (NIST IR 8545); DFR not sufficiently mature; gathering property weak-key attack found Round 4 |
| `bike-l3` | BIKE Level 3 | PQC KEM (code-based, quasi-cyclic MDPC) — NIST Level 3 | — | `BIKE-L3` | Round 3 alternate; not selected Round 4 |
| `bike-l5` | BIKE Level 5 | PQC KEM (code-based, quasi-cyclic MDPC) — NIST Level 5 | — | `BIKE-L5` | Round 3 alternate; not selected Round 4 |
| `ntru-hps-2048677` | NTRU-HPS-2048-677 | PQC KEM (lattice, NTRU) — NIST Level 1 | — | `NTRU-HPS-2048-677` | Round 3 finalist; not standardised; Hoffstein-Pipher-Silverman 1998 |
| `ntru-hps-2048821` | NTRU-HPS-2048-821 | PQC KEM (lattice, NTRU) — NIST Level 3 | — | `NTRU-HPS-2048-821` | Round 3 finalist |
| `ntru-hrss-701` | NTRU-HRSS-701 | PQC KEM (lattice, NTRU) — NIST Level 3 | — | `NTRU-HRSS-701` | Round 3 finalist; merged with NTRUEncrypt submission |
| `ntru-hps-4096821` | NTRU-HPS-4096-821 | PQC KEM (lattice, NTRU) — NIST Level 5 | — | `NTRU-HPS-4096-821` | Round 3 finalist |
| `saber-lightsaber` | LightSaber | PQC KEM (lattice, Module-LWR) — NIST Level 1 | — | `LightSaber` | Round 3 finalist; not standardised; power-of-two moduli |
| `saber-saber` | Saber | PQC KEM (lattice, Module-LWR) — NIST Level 3 | — | `Saber` | Round 3 finalist |
| `saber-firesaber` | FireSaber | PQC KEM (lattice, Module-LWR) — NIST Level 5 | — | `FireSaber` | Round 3 finalist |
| `ntruprime-sntrup761` | NTRU-Prime sntrup761 (Streamlined) | PQC KEM (lattice, non-cyclotomic NTRU) — NIST Level 3 | — | `sntrup761` | Round 3 alternate; non-cyclotomic ring to avoid cyclotomic attacks |
| `ntruprime-ntrulpr761` | NTRU-Prime ntrulpr761 (LPRime) | PQC KEM (lattice, non-cyclotomic) — NIST Level 3 | — | `ntrulpr761` | Round 3 alternate |
| `sike-p434` | SIKE-p434 | PQC KEM (isogeny) — NIST Level 1 | — | `SIKE-p434` | Round 3 alternate; **broken July 2022** by Castryck-Decru classical polynomial-time attack — do not use |
| `sike-p610` | SIKE-p610 | PQC KEM (isogeny) — NIST Level 3 | — | `SIKE-p610` | **Broken 2022** |
| `sike-p751` | SIKE-p751 | PQC KEM (isogeny) — NIST Level 5 | — | `SIKE-p751` | **Broken 2022** |

### Multivariate

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `mayo-1` | MAYO-1 | PQC signature (multivariate UOV) — L1 | — | `MAYO-1` | NIST PQC Round 2; pqc-forum |
| `mayo-2` | MAYO-2 | PQC signature (multivariate UOV) — L1 small | — | `MAYO-2` | NIST PQC Round 2 |
| `mayo-3` | MAYO-3 | PQC signature (multivariate UOV) — L3 | — | `MAYO-3` | NIST PQC Round 2 |
| `mayo-5` | MAYO-5 | PQC signature (multivariate UOV) — L5 | — | `MAYO-5` | NIST PQC Round 2 |
| `snova` | SNOVA | PQC signature (multivariate) | — | `SNOVA-*` | NIST PQC Round 2 |
| `uov` | UOV · pqov (Unbalanced Oil and Vinegar) | PQC signature (multivariate) | — | `UOV-*` | NIST PQC Round 2 |
| `qr-uov` | QR-UOV (Quotient Ring UOV) | PQC signature (multivariate) | — | `QR-UOV-*` | NIST PQC Round 2 |

### Lattice

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `hawk-512` | HAWK-512 | PQC signature (lattice, LIP) — L1 | — | `HAWK-512` | NIST PQC Round 2 |
| `hawk-1024` | HAWK-1024 | PQC signature (lattice, LIP) — L5 | — | `HAWK-1024` | NIST PQC Round 2 |

### Code-based

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `cross` | CROSS (Codes and Restricted Objects Signature Scheme) | PQC signature (code-based) | — | `CROSS-*` | NIST PQC Round 2 (Additional Signatures); NIST IR 8528 |
| `less` | LESS (Linear Equivalence Signature Scheme) | PQC signature (code-based) | — | `LESS-*` | NIST PQC Round 2 |

### MPC-in-the-Head / symmetric

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `faest-128s` | FAEST-128s (VOLEitH, AES-based) | PQC signature (MPC-in-the-Head) | — | `FAEST-128s` | NIST PQC Round 2 |
| `faest-128f` | FAEST-128f | PQC signature (MPC-in-the-Head) | — | `FAEST-128f` | NIST PQC Round 2 |
| `faest-192s` | FAEST-192s | PQC signature (MPC-in-the-Head) | — | `FAEST-192s` | NIST PQC Round 2 |
| `faest-192f` | FAEST-192f | PQC signature (MPC-in-the-Head) | — | `FAEST-192f` | NIST PQC Round 2 |
| `faest-256s` | FAEST-256s | PQC signature (MPC-in-the-Head) | — | `FAEST-256s` | NIST PQC Round 2 |
| `faest-256f` | FAEST-256f | PQC signature (MPC-in-the-Head) | — | `FAEST-256f` | NIST PQC Round 2 |
| `sdith` | SDitH (Syndrome Decoding in the Head) | PQC signature (MPC-in-the-Head, code) | — | `SDitH-*` | NIST PQC Round 2 |
| `mqom` | MQOM-v2 (MQ on my Mind) | PQC signature (MPC-in-the-Head, multivariate) | — | `MQOM-*` | NIST PQC Round 2 |
| `mirath` | Mirath · MiRitH · MIRA (MinRank in the Head) | PQC signature (MPC-in-the-Head, rank) | — | `Mirath-*` | NIST PQC Round 2 |
| `perk` | PERK (Permuted Kernels) | PQC signature (MPC-in-the-Head, permutation) | — | `PERK-*` | NIST PQC Round 2 |
| `ryde` | RYDE (Rank Syndrome Decoding Equivalence) | PQC signature (MPC-in-the-Head, rank) | — | `RYDE-*` | NIST PQC Round 2 |

### Isogeny-based

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `sqisign` | SQIsign (Special Quaternion Isogeny Signature) | PQC signature (isogeny) | — | `SQIsign-*` | NIST PQC Round 2; EUROCRYPT 2023 |
| `sqisign2d` | SQIsign2D (2-dimensional variant) | PQC signature (isogeny) | — | `SQIsign2D-*` | NIST PQC Round 2; ASIACRYPT 2024 |
| `alteq` | ALTEQ (Alternating Trilinear Form Equivalence) | PQC signature (group-action-based) | — | `ALTEQ-*` | NIST PQC Round 2; alternating trilinear forms |

### NIST Round 3 Signature Finalists and Alternates (broken or not progressed)

The following were NIST Round 3 signature candidates. They did not progress to standardisation, either due to security breaks or not being selected.

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `rainbow-i-classic` | Rainbow Level I (OV signature) | PQC signature (multivariate) — NIST Level 1 | — | `Rainbow-I-*` | Round 3 finalist; **broken 2022** (Ward Beullens, "Breaking Rainbow Takes a Weekend on a Laptop"); do not use |
| `rainbow-iii-classic` | Rainbow Level III | PQC signature (multivariate) — NIST Level 3 | — | `Rainbow-III-*` | Round 3 finalist; **broken 2022** |
| `rainbow-v-classic` | Rainbow Level V | PQC signature (multivariate) — NIST Level 5 | — | `Rainbow-V-*` | Round 3 finalist; **broken 2022** |
| `picnic-l1-fs` | Picnic-L1-FS | PQC signature (MPC-in-the-Head, symmetric) — NIST Level 1 | — | `Picnic-L1-*` | Round 3 alternate; uses LowMC block cipher; sig ~12.6 kB at L1; not standardised; superseded by FAEST |
| `picnic-l3-fs` | Picnic-L3-FS | PQC signature (MPC-in-the-Head, symmetric) — NIST Level 3 | — | `Picnic-L3-*` | Round 3 alternate; sig ~27.5 kB |
| `picnic-l5-fs` | Picnic-L5-FS | PQC signature (MPC-in-the-Head, symmetric) — NIST Level 5 | — | `Picnic-L5-*` | Round 3 alternate; sig ~48.7 kB |
| `gemss-128` | GeMSS-128 (Big-Field multivariate) | PQC signature (multivariate) — NIST Level 1 | — | `GeMSS-128` | Round 3 alternate; sig ~33 bytes at L1; pk ~350 KB; security significantly weakened by subsequent cryptanalysis; do not use |
| `gemss-192` | GeMSS-192 | PQC signature (multivariate) — NIST Level 3 | — | `GeMSS-192` | Round 3 alternate; broken/weakened |
| `gemss-256` | GeMSS-256 | PQC signature (multivariate) — NIST Level 5 | — | `GeMSS-256` | Round 3 alternate; broken/weakened |

---

## 14. NIST SP 800-90A DRBGs

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `hash-drbg-sha256` | Hash_DRBG-SHA-256 | DRBG (hash-based) | — | `Hash_DRBG-SHA-256` | NIST SP 800-90A Rev 1 |
| `hash-drbg-sha384` | Hash_DRBG-SHA-384 | DRBG (hash-based) | — | `Hash_DRBG-SHA-384` | NIST SP 800-90A Rev 1 |
| `hash-drbg-sha512` | Hash_DRBG-SHA-512 | DRBG (hash-based) | — | `Hash_DRBG-SHA-512` | NIST SP 800-90A Rev 1 |
| `hash-drbg-sha1` | Hash_DRBG-SHA-1 | DRBG (hash-based, legacy) | — | `Hash_DRBG-SHA-1` | SP 800-90A Rev 1 (to be removed in Rev 2) |
| `hmac-drbg-sha256` | HMAC_DRBG-SHA-256 | DRBG (HMAC-based) | — | `HMAC_DRBG-SHA-256` | NIST SP 800-90A Rev 1 |
| `hmac-drbg-sha384` | HMAC_DRBG-SHA-384 | DRBG (HMAC-based) | — | `HMAC_DRBG-SHA-384` | NIST SP 800-90A Rev 1 |
| `hmac-drbg-sha512` | HMAC_DRBG-SHA-512 | DRBG (HMAC-based) | — | `HMAC_DRBG-SHA-512` | NIST SP 800-90A Rev 1 |
| `ctr-drbg-aes-128` | CTR_DRBG-AES-128 | DRBG (block cipher CTR) | — | `CTR_DRBG-AES-128` | NIST SP 800-90A Rev 1 |
| `ctr-drbg-aes-192` | CTR_DRBG-AES-192 | DRBG (block cipher CTR) | — | `CTR_DRBG-AES-192` | NIST SP 800-90A Rev 1 |
| `ctr-drbg-aes-256` | CTR_DRBG-AES-256 | DRBG (block cipher CTR) | — | `CTR_DRBG-AES-256` | NIST SP 800-90A Rev 1 |
| `ctr-drbg-3des` | CTR_DRBG-3DES | DRBG (legacy) | — | `CTR_DRBG-3DES` | SP 800-90A Rev 1 (to be removed in Rev 2) |
| `dual-ec-drbg` | Dual_EC_DRBG | DRBG — disallowed (backdoored) | — | `Dual_EC_DRBG` | SP 800-90A (withdrawn 2015); disallowed |

---

## 15. Accumulator-based CSPRNGs

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `fortuna` | Fortuna | Accumulator-based CSPRNG | — | `Fortuna[-{blockCipher}][-{hashAlgorithm}]` | Ferguson & Schneier 2003; macOS /dev/random |
| `yarrow` | Yarrow | Accumulator-based CSPRNG (deprecated) | — | `Yarrow[-{blockCipher}][-{hashAlgorithm}]` | Kelsey, Schneier & Ferguson 1999 (superseded by Fortuna) |

---

## 16. Stream-Cipher-based CSPRNGs and OS APIs

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `chacha20-drng` | ChaCha20-DRNG (Linux kernel RNG) | CSPRNG (stream-cipher-based) | — | `ChaCha20-DRNG` | Linux kernel ≥ 4.8; /dev/urandom |
| `getrandom` | getrandom() syscall | OS entropy API | — | `getrandom()` | Linux ≥ 3.17; man 2 getrandom |
| `dev-urandom` | /dev/urandom | OS entropy API | — | `/dev/urandom` | Linux / macOS / BSD |
| `dev-random` | /dev/random | OS entropy API | — | `/dev/random` | Linux (= /dev/urandom since 5.6) / macOS |
| `bcryptgenrandom` | BCryptGenRandom | OS entropy API (Windows) | — | `BCryptGenRandom` | Windows CNG; CTR_DRBG-AES-256 internally |
| `getentropy` | getentropy() | OS entropy API | — | `getentropy()` | macOS ≥ 10.12; OpenBSD; glibc ≥ 2.25 |
| `rdrand` | RDRAND (Intel/AMD) | Hardware RNG | — | `RDRAND` | Intel SDM; use with OS-entropy mixing |
| `rdseed` | RDSEED (Intel/AMD) | Hardware entropy source | — | `RDSEED` | Intel SDM; raw conditioned entropy |
| `tpm-rng` | TPM RNG (TCG TPM 2.0) | Hardware RNG (trusted) | — | `TPM_RNG` | TCG TPM 2.0 specification |
| `rc4-prng` | RC4-PRNG · ARC4RANDOM (legacy) | CSPRNG (deprecated) | — | `RC4-PRNG` | BSD arc4random pre-2014 (replaced by ChaCha20) |

---

## 17. Non-cryptographic PRNGs (statistical use only)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `mt19937` | Mersenne Twister (MT19937) | Non-cryptographic PRNG | — | `MT19937` | Matsumoto & Nishimura 1998; **not crypto-safe** |
| `xoshiro256` | Xoshiro256 (++/+/**) | Non-cryptographic PRNG | — | `Xoshiro(256\|512)(+\|++\|**)` | Blackman & Vigna 2018; **not crypto-safe** |
| `xoroshiro` | Xoroshiro128 (++/+/**) | Non-cryptographic PRNG | — | `Xoroshiro(128\|64)(+\|++\|**)` | Blackman & Vigna 2018; **not crypto-safe** |
| `pcg` | PCG (Permuted Congruential Generator) | Non-cryptographic PRNG | — | `PCG-*` | O'Neill 2014; **not crypto-safe** |
| `lcg` | LCG (Linear Congruential Generator) | Non-cryptographic PRNG | — | `LCG-*` | Knuth 1968; **not crypto-safe** |
| `splitmix64` | SplitMix64 | Non-cryptographic PRNG | — | `SplitMix64` | Guy Steele et al.; **not crypto-safe** |

---

## 18. Padding and Encoding Schemes

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `oaep` | OAEP (Optimal Asymmetric Encryption Padding) | Padding scheme | — | `RSAES-OAEP-{keyLength}-{hashAlgorithm}` | RFC 8017; NIST SP 800-131A |
| `pss` | PSS (Probabilistic Signature Scheme) | Padding scheme | — | `RSASSA-PSS-{keyLength}-{hashAlgorithm}[-{saltLength}]` | RFC 8017; FIPS 186-5 |
| `pkcs1-v1-5` | PKCS#1 v1.5 padding | Padding scheme (deprecated for encryption) | — | `RSAES-PKCS1-{keyLength}` | RFC 8017 |
| `mgf1` | MGF1 (Mask Generation Function 1) | Mask generation function | — | `MGF1-{hashAlgorithm}` | RFC 8017 §B.2.1 |
| `pkcs7` | PKCS#7 padding | Padding scheme | — | — | RFC 5652 |

---

## 19. Composite and hybrid Constructs

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `x25519mlkem768` | X25519+ML-KEM-768 hybrid KEM | Hybrid KEM (PQC + classical) | `1.3.9999.0.1` (draft) | `ECDH-X25519+ML-KEM-768` | IETF draft-kwiatkowski-tls-ecdhe-mlkem; Go 1.24+ TLS default |
| `x25519kyber768` | X25519+Kyber768 hybrid KEM (pre-standard) | Hybrid KEM (draft) | — | `ECDH-X25519+Kyber-768` | Cloudflare / Google deployment (pre-FIPS 203) |
| `p256mlkem768` | P-256+ML-KEM-768 hybrid KEM | Hybrid KEM | — | `ECDH-P-256+ML-KEM-768` | IETF TLS WG |
| `composite-sig` | Composite signature (classical + PQC) — generic | Composite signature | — | `{classicalSig}+{pqcSig}` | IETF draft-ounsworth-pq-composite-sigs |

### Composite ML-DSA (IETF LAMPS, draft-ietf-lamps-pq-composite-sigs-15)

Each composite algorithm combines ML-DSA with a traditional signature algorithm, producing a single public key, private key, and signature. An adversary must break **both** components simultaneously. OIDs are in the `1.3.6.1.5.5.7.6` arc (PKIX algorithms, IANA-assigned). All provide EUF-CMA security; none provide SUF-CMA. The specification is an IETF Internet-Draft (February 2026); OIDs are registered.

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `mldsa44-rsa2048-pss-sha256` | ML-DSA-44 + RSA-2048-PSS-SHA256 | Composite PQC/classical signature — L1 | `1.3.6.1.5.5.7.6.37` | `MLDSA44-RSA2048-PSS-SHA256` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa44-rsa2048-pkcs15-sha256` | ML-DSA-44 + RSA-2048-PKCS#1v1.5-SHA256 | Composite PQC/classical signature — L1 | `1.3.6.1.5.5.7.6.38` | `MLDSA44-RSA2048-PKCS15-SHA256` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa44-ed25519-sha512` | ML-DSA-44 + Ed25519-SHA512 | Composite PQC/classical signature — L1 | `1.3.6.1.5.5.7.6.39` | `MLDSA44-Ed25519-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa44-ecdsa-p256-sha256` | ML-DSA-44 + ECDSA-P-256-SHA256 | Composite PQC/classical signature — L1 | `1.3.6.1.5.5.7.6.40` | `MLDSA44-ECDSA-P256-SHA256` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa65-rsa3072-pss-sha512` | ML-DSA-65 + RSA-3072-PSS-SHA512 | Composite PQC/classical signature — L3 | `1.3.6.1.5.5.7.6.41` | `MLDSA65-RSA3072-PSS-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa65-rsa3072-pkcs15-sha512` | ML-DSA-65 + RSA-3072-PKCS#1v1.5-SHA512 | Composite PQC/classical signature — L3 | `1.3.6.1.5.5.7.6.42` | `MLDSA65-RSA3072-PKCS15-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa65-rsa4096-pss-sha512` | ML-DSA-65 + RSA-4096-PSS-SHA512 | Composite PQC/classical signature — L3 | `1.3.6.1.5.5.7.6.43` | `MLDSA65-RSA4096-PSS-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa65-rsa4096-pkcs15-sha512` | ML-DSA-65 + RSA-4096-PKCS#1v1.5-SHA512 | Composite PQC/classical signature — L3 | `1.3.6.1.5.5.7.6.44` | `MLDSA65-RSA4096-PKCS15-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa65-ecdsa-p256-sha512` | ML-DSA-65 + ECDSA-P-256-SHA512 | Composite PQC/classical signature — L3 | `1.3.6.1.5.5.7.6.45` | `MLDSA65-ECDSA-P256-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa65-ecdsa-p384-sha512` | ML-DSA-65 + ECDSA-P-384-SHA512 | Composite PQC/classical signature — L3 | `1.3.6.1.5.5.7.6.46` | `MLDSA65-ECDSA-P384-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa65-ecdsa-bp256-sha512` | ML-DSA-65 + ECDSA-brainpoolP256r1-SHA512 | Composite PQC/classical signature — L3 | `1.3.6.1.5.5.7.6.47` | `MLDSA65-ECDSA-BP256-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa65-ed25519-sha512` | ML-DSA-65 + Ed25519-SHA512 | Composite PQC/classical signature — L3 | `1.3.6.1.5.5.7.6.48` | `MLDSA65-Ed25519-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa87-ecdsa-p384-sha512` | ML-DSA-87 + ECDSA-P-384-SHA512 | Composite PQC/classical signature — L5 | `1.3.6.1.5.5.7.6.49` | `MLDSA87-ECDSA-P384-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa87-ecdsa-bp384-sha512` | ML-DSA-87 + ECDSA-brainpoolP384r1-SHA512 | Composite PQC/classical signature — L5 | `1.3.6.1.5.5.7.6.50` | `MLDSA87-ECDSA-BP384-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa87-ed448-shake256` | ML-DSA-87 + Ed448-SHAKE256/64 | Composite PQC/classical signature — L5 | `1.3.6.1.5.5.7.6.51` | `MLDSA87-Ed448-SHAKE256` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa87-rsa3072-pss-sha512` | ML-DSA-87 + RSA-3072-PSS-SHA512 | Composite PQC/classical signature — L5 | `1.3.6.1.5.5.7.6.52` | `MLDSA87-RSA3072-PSS-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa87-rsa4096-pss-sha512` | ML-DSA-87 + RSA-4096-PSS-SHA512 | Composite PQC/classical signature — L5 | `1.3.6.1.5.5.7.6.53` | `MLDSA87-RSA4096-PSS-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |
| `mldsa87-ecdsa-p521-sha512` | ML-DSA-87 + ECDSA-P-521-SHA512 | Composite PQC/classical signature — L5 | `1.3.6.1.5.5.7.6.54` | `MLDSA87-ECDSA-P521-SHA512` | draft-ietf-lamps-pq-composite-sigs-15 |

---

## 20. Additional symmetric Block Ciphers (historical / legacy)

> Included for SPDX coverage. These ciphers appear in legacy software, forensic analysis, and SBOM scanning contexts but are not approved for new use.

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `3way` | 3-Way | Symmetric block cipher (historical) | — | `3Way-*` | Daemen 1994; 96-bit block |
| `tea` | TEA (Tiny Encryption Algorithm) | Symmetric block cipher (legacy) | — | `TEA-*` | Wheeler & Needham 1994; 64-bit block; broken |
| `xtea` | XTEA (eXtended TEA) | Symmetric block cipher (legacy) | — | `XTEA-*` | Wheeler & Needham 1997; patched TEA |
| `threefish` | Threefish | Symmetric block cipher (underlying Skein) | — | `Threefish-[256\|512\|1024]-*` | Ferguson et al. 2010; underlies Skein hash |
| `skipjack` | Skipjack | Symmetric block cipher (classified/historical) | — | `Skipjack-*` | NSA 1998 (declassified); 80-bit key; Clipper chip |
| `misty1` | MISTY1 | Symmetric block cipher (telecom) | `0.4.0.127.0.7.1.1.1.1.0` | `MISTY1-*` | Matsui 1997; basis of KASUMI (3GPP) |
| `kasumi` | KASUMI | Symmetric block cipher (3GPP) | — | `KASUMI-*` | 3GPP TS 35.202; derived from MISTY1; used in 2G/3G |
| `noekeon` | NOEKEON | Symmetric block cipher | — | `NOEKEON-*` | Daemen et al. 2000; NESSIE submission |
| `khazad` | Khazad | Symmetric block cipher | — | `Khazad-*` | Barreto & Rijmen 2000; NESSIE finalist |
| `shacal` | SHACAL | Symmetric block cipher (SHA-1 based) | — | `SHACAL-[1\|2]-*` | Handschuh & Naccache 2001; NESSIE |
| `fcrypt` | FC (Fast DES variant) | Symmetric block cipher (legacy) | — | `FCrypt-*` | —; DES-derived |
| `lucifer` | Lucifer | Symmetric block cipher (historical) | — | `Lucifer-*` | IBM 1970s; precursor to DES |
| `loki91` | LOKI91 | Symmetric block cipher (historical) | — | `LOKI91-*` | Brown et al. 1991 |
| `feal` | FEAL (Fast Data Encipherment Algorithm) | Symmetric block cipher (broken) | — | `FEAL-*` | Shimizu & Miyaguchi 1987; cryptanalyzed |
| `shark` | SHARK | Symmetric block cipher (historical) | — | `SHARK-*` | Daemen et al. 1996; precursor to Rijndael |
| `multi2` | MULTI2 | Symmetric block cipher (broadcast) | — | `MULTI2-*` | Hitachi; used in ISDB broadcast encryption |
| `cobra` | Cobra | Symmetric block cipher | — | `Cobra-*` | —; AES finalist era |
| `ice` | ICE (Information Concealment Engine) | Symmetric block cipher | — | `ICE-*` | Kwan 1997 |
| `juniper` | Juniper | Symmetric block cipher | — | `Juniper-*` | — |
| `nimbus` | Nimbus | Symmetric block cipher | — | `Nimbus-*` | — |
| `tcrypt` | TCrypt | Symmetric block cipher | — | `TCrypt-*` | — |
| `zipcrypt` | ZipCrypt | Symmetric encryption (ZIP legacy) | — | `ZipCrypt-*` | PKZIP legacy; cryptographically weak |

---

## 21. Additional Stream Ciphers (eSTREAM portfolio and telecom)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `zuc` | ZUC (祖冲之) | Stream cipher (3GPP) | — | `ZUC-*` | 3GPP TS 35.221; 128-EEA3/128-EIA3; LTE/5G |
| `snow-3g` | SNOW 3G | Stream cipher (3GPP) | — | `SNOW-3G-*` | 3GPP TS 35.216; UEA2/UIA2; active in LTE |
| `snow-v` | SNOW-V | Stream cipher (5G candidate) | — | `SNOW-V-*` | Ekdahl et al. 2019; 5G candidate |
| `rabbit` | Rabbit | Stream cipher | — | `Rabbit-*` | Boesgaard et al. 2003; eSTREAM portfolio (SW) |
| `hc-128` | HC-128 | Stream cipher | — | `HC-128` | Wu 2004; eSTREAM portfolio (SW) |
| `hc-256` | HC-256 | Stream cipher | — | `HC-256` | Wu 2004; eSTREAM portfolio (SW) |
| `sosemanuk` | SOSEMANUK | Stream cipher | — | `SOSEMANUK-*` | Berbain et al. 2005; eSTREAM portfolio (SW) |
| `f8` | f8 (UMTS confidentiality) | Stream cipher mode (3GPP) | — | `f8-*` | 3GPP TS 35.201; uses KASUMI |
| `panama` | PANAMA | Hash / stream cipher (broken) | — | `PANAMA-*` | Daemen & Clapp 1998; broken |
| `seal` | SEAL (Software-Optimised Encryption Algorithm) | Stream cipher (legacy) | — | `SEAL-*` | Rogaway & Coppersmith 1994 |
| `quad` | QUAD | Stream cipher (multivariate) | — | `QUAD-*` | Berbain et al. 2006 |
| `sober` | SOBER / SOBER-128 | Stream cipher | — | `SOBER-*` | Rose 1998; eSTREAM candidate |
| `vmpc` | VMPC (Variably Modified Permutation Composition) | Stream cipher | — | `VMPC-*` | Zoltak 2004 |
| `wake` | WAKE (Word Auto Key Encryption) | Stream cipher | — | `WAKE-*` | Wheeler 1993 |
| `cmea` | CMEA (Cellular Message Encryption Algorithm) | Stream cipher (broken) | — | `CMEA-*` | CTIA standard; broken 1997 |
| `gea` | GEA (GPRS Encryption Algorithm) | Stream cipher (telecom, weak) | — | `GEA-[0\|1\|2\|3\|4\|5]-*` | 3GPP GPRS; GEA-1 intentionally weakened (2021 disclosure) |
| `a5-1` | A5/1 | Stream cipher (GSM, weak) | — | `A5/1` | 3GPP TS 55.205; used in 2G GSM calls; practically broken |
| `a5-2` | A5/2 | Stream cipher (GSM, broken) | — | `A5/2` | 3GPP TS 55.206; intentionally weakened export variant; prohibited since 2006 |
| `128-eea1` | 128-EEA1 (SNOW 3G confidentiality) | Confidentiality algorithm (3GPP) | — | `128-EEA1` | 3GPP TS 33.401; 4G LTE encryption using SNOW 3G |
| `128-eia1` | 128-EIA1 (SNOW 3G integrity) | Integrity algorithm (3GPP) | — | `128-EIA1` | 3GPP TS 33.401; 4G LTE integrity using SNOW 3G |
| `128-eea3` | 128-EEA3 (ZUC confidentiality) | Confidentiality algorithm (3GPP) | — | `128-EEA3` | 3GPP TS 33.401; 4G/5G LTE encryption using ZUC |
| `128-eia3` | 128-EIA3 (ZUC integrity) | Integrity algorithm (3GPP) | — | `128-EIA3` | 3GPP TS 33.401; 4G/5G LTE integrity using ZUC |
| `3gpp-xor` | 3GPP-XOR (null/XOR algorithm) | Test/null algorithm (3GPP) | — | `3GPP-XOR[-MAC]` / `3GPP-XOR[-KDF]` | 3GPP TS 35.208; reference implementation only; not for production use |
| `milenage` | MILENAGE | Authentication and key generation (3GPP AKA) | — | `MILENAGE[-MAC]` / `MILENAGE[-KDF]` | 3GPP TS 35.206; used in 3G/4G/5G USIM authentication; based on AES-128 |
| `tuak` | TUAK | Authentication and key generation (3GPP AKA) | — | `TUAK[-MAC]` / `TUAK[-KDF]` | 3GPP TS 35.231; alternative to MILENAGE; based on Keccak (SHA-3) |
| `sapphire` | Sapphire / Sapphire-II | Stream cipher (historical) | — | `Sapphire-*` | Mister & Adams 1996; variable key length |
| `rc4-hmac` | RC4-HMAC | Authenticated encryption (Kerberos legacy) | — | `RC4-HMAC[-{variant}]` | Windows Kerberos (RC4 + HMAC-MD5); ARCFOUR-HMAC; deprecated (RFC 8429) |

---

## 22. Additional Hash Functions (historical and specialised)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `md2` | MD2 | Hash function (broken) | `1.2.840.113549.2.2` | `MD2` | RFC 1319; SP 800-131A (disallowed) |
| `md6` | MD6 | Hash function (withdrawn) | — | `MD6-{outputLength}` | Rivest et al. 2008; SHA-3 candidate; withdrawn |
| `ripemd` | RIPEMD family | Hash function | `1.3.36.3.2.1` (RIPEMD-160) | `RIPEMD-[128\|160\|256\|320]` | ISO/IEC 10118-3 |
| `whirlpool` | Whirlpool | Hash function | `1.0.10118.3.0.55` | `Whirlpool` | ISO/IEC 10118-3; NESSIE |
| `tiger` | Tiger | Hash function | — | `Tiger-[128\|160\|192]` | Anderson & Biham 1996; 192-bit output |
| `skein` | Skein | Hash function / XOF | — | `Skein-[256\|512\|1024]-{outputLength}` | Ferguson et al. 2010; SHA-3 finalist; underlies BLAKE3 ideas |
| `haval` | HAVAL | Hash function | — | `HAVAL-{passes}-{outputLength}` | Zheng et al. 1992; variable output/passes |
| `mdc2` | MDC-2 | Hash function (Matyas-Meyer-Oseas) | `1.3.14.7.2.1.1` | `MDC-2` | ISO/IEC 10118-2 |
| `snerfu` | SNERFU | Hash function | — | `SNERFU-*` | — |
| `fnv1` | FNV-1 / FNV-1a (Fowler–Noll–Vo) | Non-cryptographic hash | — | `FNV1-[32\|64\|128]-*` | Fowler, Noll & Vo 1991; **not crypto-safe** |
| `fasthash` | FastHash | Non-cryptographic hash | — | `FastHash-*` | — |

---

## 23. Non-cryptographic Checksums

> Not suitable for any security-relevant purpose. Included for SBOM scanning completeness.

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `crc32` | CRC-32 (Cyclic Redundancy Check) | Checksum (non-cryptographic) | — | `CRC-32` | ISO 3309; Ethernet; ZIP |
| `crc16` | CRC-16 | Checksum (non-cryptographic) | — | `CRC-16` | — |
| `adler32` | Adler-32 | Checksum (non-cryptographic) | — | `Adler-32` | RFC 1950; zlib |
| `fletcher` | Fletcher's Checksum | Checksum (non-cryptographic) | — | `Fletcher-[16\|32\|64]` | Fletcher 1982 |

---

## 24. Additional asymmetric Schemes (historical)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `elgamal` | ElGamal | Asymmetric encryption / signature | — | `ElGamal-{keyLength}` | Taher ElGamal 1985; used in OpenPGP (RFC 4880) |
| `ntruencrypt` | NTRUEncrypt | Asymmetric encryption (lattice, historical) | — | `NTRUEncrypt-{parameterSet}` | NTRU Cryptosystems 1996; patents in public domain (Security Innovation, 2017) |
| `rabin` | Rabin | Asymmetric encryption | — | `Rabin-{keyLength}` | Rabin 1979 |
| `blum-goldwasser` | Blum-Goldwasser | Asymmetric encryption (probabilistic) | — | `BlumGoldwasser-*` | Blum & Goldwasser 1984 |
| `luc` | LUC | Asymmetric encryption (Lucas sequence) | — | `LUC-{keyLength}` | Smith & Lennon 1993 |
| `xtr` | XTR | Asymmetric (compact DH variant) | — | `XTR-*` | Lenstra & Verheul 2000 |
| `srp` | SRP (Secure Remote Password) | Password-authenticated key exchange | — | `SRP-{version}-{hashAlgorithm}` | RFC 2945; RFC 5054 (TLS-SRP) |
| `mceliece` | McEliece | Asymmetric encryption (code-based, historical) | — | `McEliece-*` | McEliece 1978; basis for modern code-based PQC |

---

## 25. PKCS and Protocol Encoding Frameworks

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `pbes1` | PBES1 (Password-Based Encryption Scheme 1) | Password-based encryption (deprecated) | `1.2.840.113549.1.5.3` (arc) | `PBES1-{hashAlgorithm}-{cipherAlgorithm}` | RFC 8018 §6.1; deprecated in favour of PBES2 |
| `pbes2` | PBES2 (Password-Based Encryption Scheme 2) | Password-based encryption | `1.2.840.113549.1.5.13` | `PBES2-{kdf}-{encryptionAlgorithm}` | RFC 8018 §6.2; PKCS#5 v2.1 |
| `pbe` | PBE (Password-Based Encryption, generic) | Password-based encryption framework | — | `PBE-*` | PKCS#5; RFC 8018 |
| `pkcs12` | PKCS#12 (PFX) | Key/certificate bundle format | `1.2.840.113549.1.12` | — | RFC 7292; certificate + private key containers |
| `x509` | X.509 | PKI certificate framework | `2.5.4` (arc) | — | ITU-T X.509; RFC 5280 |
| `cms` | CMS (Cryptographic Message Syntax) | Signed/encrypted message format | `1.2.840.113549.1.9.16` (arc) | — | RFC 5652 |
| `asn1` | ASN.1 (Abstract Syntax Notation One) | Encoding / serialisation framework | — | — | ITU-T X.680; DER/BER encoding of cryptographic structures |

---

## 26. Additional Password Hashing (Windows / system)

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `mscash` | MSCash (Domain Cached Credentials v1) | Password hashing (Windows) | — | `MSCash-*` | Windows NT/2000; MD4-based; weak |
| `mscash2` | MSCash2 (Domain Cached Credentials v2) | Password hashing (Windows) | — | `MSCash2-*` | Windows Vista+; PBKDF2-SHA1(10240 iterations); weak |

---

## 27. Additional random Number Generators

| Id | Name | Crypto Class | OID | Pattern | References |
|:---|:---|:---|:---|:---|:---|
| `isaac` | ISAAC (Indirection, Shift, Accumulate, Add, Count) | PRNG (fast; not NIST-approved) | — | `ISAAC` | Jenkins 1996; fast non-cryptographic PRNG |
| `ansi-x931` | ANSI X9.31 PRNG | PRNG / RNG standard (legacy) | — | `ANSIX931-{blockCipher}` | ANSI X9.31 (withdrawn 2011; removed from FIPS 140-2 approved list 2016) |

---

## Summary Counts

<!-- AUTOGEN:BEGIN summary-counts -->
| Category | Count |
|:---|:---|
| Symmetric block ciphers (approved + legacy, incl. 2TDEA, Magma) | 43 |
| Symmetric stream ciphers (incl. 3GPP: A5, EEA/EIA, MILENAGE, TUAK) | 32 |
| Block cipher modes (inc. AEAD, FPE, tweakable, Ascon-AEAD128) | 32 |
| Hash functions and XOFs (incl. SP 800-185 TupleHash/ParallelHash, GOSTR3411) | 46 |
| Non-cryptographic checksums | 4 |
| Message authentication codes (incl. KMACXOF128/256, GOST MACs) | 20 |
| Key Encapsulation and asymmetric Encryption (incl. DLIES) | 12 |
| HPKE ciphersuites (DHKEM variants) | 5 |
| Digital Signatures, stateless (incl. SM9, GOSTR3410) | 14 |
| Digital Signatures, stateful | 4 |
| Key agreement algorithms (incl. SPAKE2+, OPAQUE-3DH, MLS, SRTP) | 13 |
| Named elliptic curves and groups | 133 |
| Key derivation functions (incl. CatKDF, KeyCombine) | 13 |
| Password hashing (incl. Windows) | 10 |
| Password-based encryption frameworks | 3 |
| PKCS / protocol frameworks | 4 |
| Post-quantum KEMs (lifecycle breakdown below) | 29 |
| Post-quantum signatures (lifecycle breakdown below) | 66 |
| NIST SP 800-90A DRBGs | 12 |
| Accumulator-based CSPRNGs | 2 |
| OS entropy APIs and hardware RNGs | 10 |
| Non-cryptographic PRNGs (incl. Xoroshiro) | 6 |
| Additional random number generators (ISAAC, ANSI X9.31) | 2 |
| Padding / encoding schemes | 5 |
| Composite / hybrid constructs (incl. Composite ML-DSA) | 22 |
| **Total** | **542** |
<!-- AUTOGEN:END summary-counts -->

### Post-quantum Algorithm Counts by Lifecycle

The two consolidated post-quantum rows above are expanded here by
standardisation lifecycle. This table is **autogenerated** from the `cr-pqc.yaml`
registry (the single source of truth) and replaces the previously
hand-maintained per-lifecycle PQC rows; regenerate it with
`python3 scripts/generate_status_tables_from_yaml.py`.

<!-- AUTOGEN:BEGIN pqc-lifecycle-counts -->
| Function | Lifecycle | Count |
|:---|:---|---:|
| KEMs | standardised / selected | 6 |
| KEMs | candidate / broken | 36 |
| Signatures | standardised | 30 |
| Signatures | selected / draft | 2 |
| Signatures | candidate | 29 |
| Signatures | broken | 49 |
| **Total** | parameter-set instantiations | **152** |

_Autogenerated from `ae-pattern-validator/.../registry/cr-pqc.yaml` by `scripts/generate_status_tables_from_yaml.py`; counts parameter-set instantiations bucketed by `category × lifecycle` (see [`management/registry-lifecycle-taxonomy.md`](management/registry-lifecycle-taxonomy.md)). An instantiation is counted only when it is spelled in the entry's own parameter vocabulary (an OID-bearing parameter value, or an `oidMap` key composed of declared parameter values such as `SHA2-128s` or `512-90s`); vendor OID arcs that enumerate leaves beyond the declared parameters (BouncyCastle / OQS maps added by the OID coverage audit) do not inflate it. This is the YAML-faithful view and may exceed the consolidated post-quantum rows in the Summary Counts table above, which count representative catalogue rows: the registry enumerates instantiations (e.g. Classic McEliece systematic / `f` variants, FAEST `s` / `f` × levels, the withdrawn Round 3 Kyber `90s` / Dilithium `aes` / SPHINCS+ `robust` variants) that the catalogue prose collapses._
<!-- AUTOGEN:END pqc-lifecycle-counts -->

---

## SPDX Coverage Notes

Cross-referenced against the [SPDX Cryptographic Algorithm List](https://github.com/spdx/cryptographic-algorithm-list/tree/main/yaml) (CC0 1.0, 127 entries; re-verified 2026-06-16). SPDX defines a flat enumeration of named algorithm identifiers used in SPDX SBOM documents. The 2026-06-16 resync found one upstream change since the April 2026 sync: SPDX renamed the mis-named `gost.yaml` to `gostr3412-2015.yaml` (2026-06-03) to match its `id` field — the identifier is the 64-bit Magma cipher (GOST R 34.12-2015, RFC 8891), not a generic GOST umbrella. The registry mapping was corrected from `spdx:gost` to `spdx:gostr3412-2015` → Magma accordingly.

- All 127 SPDX entries are covered by this table (verified by `SpdxCoverageTest` in the validator).
- Entries added solely for SPDX coverage are in sections 20–27.
- Entries of this table that are not in the SPDX list: PQC, HPKE/DHKEM, modes, curves, RNGs, KDFs, Composite
  ML-DSA, Ascon, HashML-DSA, HashSLH-DSA, SM9, SPAKE2/+, OPAQUE-3DH, 3GPP AKA/EEA/EIA.

SPDX entries not mapped (no standard cryptographic definition found): `dcc`, `ssha` (salted SHA — implementation convention, not an algorithm), `blakex` (BLAKE umbrella — covered by BLAKE2/3 entries in this table).

---

## CycloneDX Coverage Notes

Cross-referenced against the [CycloneDX Cryptography Registry](https://github.com/CycloneDX/specification/blob/master/schema/cryptography-defs.json) (Apache 2.0). CycloneDX defines a **pattern vocabulary** — parameterised template strings used in the `cryptographicProperties.algorithm` and `algorithmProperties.primitiveType` fields of CycloneDX SBOM documents. Unlike SPDX's flat enumeration, CycloneDX patterns cover entire algorithm families via `{placeholder}` variables and wildcard notation.

> [!NOTE]
> **Re-verified 2026-10-04** against upstream `cryptography-defs.json` commit `24d7698` (2026-08-15, "extend GOST registry with 2012/2015 algorithms and curve OIDs"): the GOST family gained `GOSTR3410-2012-(256|512)`, `GOSTR3411-2012-(256|512)`, `HMAC-GOSTR3411-2012-(256|512)`, `Magma[-{mode}][-{padding}]` and `Kuznyechik[-{mode}][-{padding}]`, and the `gost` curve group gained OIDs for the CryptoPro and TC26 parameter sets. All resolve: the five algorithm patterns against the existing canonical families (Kuznyechik through the alias on Grasshopper), the compact `GOST28147` / `GOST28147_MAC` forms (renamed upstream from the `GOST38147` typo on 2026-05-02) through `cr-cdx.yaml`, with the typo forms retained as deprecated aliases for older tooling. 98 families / 167 variants / 246 curves upstream; the file's own `lastUpdated` field still says 2026-02-24.

### Coverage Model

The `Pattern` column in this table directly uses CycloneDX pattern notation. Every entry with a non-empty Pattern value is CycloneDX-compatible. The `{placeholder}` parameters in Pattern values are documented in `cryptographic-parameters.md`.

<!-- AUTOGEN:BEGIN pattern-type-counts -->
| Pattern type | Count | Example |
|:---|:---|:---|
| Parameterised (`{placeholder}`) | 88 | `AES-{keyLength}-{mode}`, `ECDSA-{ellipticCurve}-{hashAlgorithm}` |
| Fixed name / wildcard (`*`) | 411 | `SHA-256`, `ML-KEM-768`, `FAEST-128s` |
| No pattern defined | 43 | `ristretto255`, `decaf448`, `pkcs7`, `pkcs12`, `x509`, `cms`, `asn1` |
<!-- AUTOGEN:END pattern-type-counts -->

The entries without a pattern are named curves and groups for which no pattern is defined (§10) and structural or
encoding constructs (padding, PKI containers) rather than cryptographic primitives; they are documented here for
completeness.

### Coverage by Scope

> **REVIEW:** the counts in this table were established by hand in April 2026 against the CycloneDX registry of
> that time and are not guarded by a check. The catalogue has grown since (see [Summary Counts](#summary-counts)); the
> rows are kept as the record of that analysis until it is repeated.

| Scope | In CycloneDX? | Count | Notes |
|:---|:---|:---|:---|
| Core approved algorithms (§1–§12, §14–§18) | ✅ Yes | ~245 | AES, SHA-2/3, Ascon, RSA, ECDSA, ECDH, SM9, HPKE, ML-KEM, ML-DSA, HashML-DSA, SLH-DSA, HashSLH-DSA, LMS, XMSS, DRBGs, CSPRNGs, SPAKE2, OPAQUE-3DH, 3GPP AKA algorithms (MILENAGE, TUAK, 128-EEA*/EIA*, 3GPP-XOR), A5/1, A5/2, etc. |
| FN-DSA / Falcon (§7) | ❌ No | 2 | FIPS 206 in development, no public draft yet; OIDs experimental only; not yet in CycloneDX registry as of April 2026. |
| HQC (§6) | ❌ No | 3 | NIST selected March 2025; FIPS pending (~2027); no OIDs assigned yet; not yet in CycloneDX registry as of April 2026. |
| NIST Round 2 additional PQC signature candidates (§13) | ❌ No | 24 | MAYO, SNOVA, UOV, QR-UOV, HAWK, CROSS, LESS, FAEST, SDitH, MQOM, Mirath, PERK, RYDE, SQIsign — not in current CycloneDX registry. |
| NIST Round 3 non-standardised / broken signatures (§13) | ❌ No | 9 | Rainbow (broken), Picnic, GeMSS (broken) — not standardised, not in CycloneDX. |
| NIST Round 3 non-standardised KEMs (§13 sub-section) | ❌ No | 20 | Classic McEliece, BIKE, NTRU, Saber, NTRU-Prime, SIKE (broken) — not in CycloneDX. |
| FrodoKEM (§6) | ❌ No | 3 | Conservative non-NIST KEM; not in CycloneDX registry. |
| Composite ML-DSA (§19 sub-section) | ❌ No | 18 | IETF LAMPS draft (Feb 2026); not yet in CycloneDX registry as of April 2026. |
| Individual DHKEM entries (§9) | ❌ No | 5 | Each DHKEM variant is an individual entry here; CycloneDX uses the parameterised `HPKE-{kem}-{kdf}-{aead}` parent pattern instead of enumerating DHKEM sub-types. |
| MQV (§9) | ❌ No | 1 | General MQV not in CycloneDX; only ECMQV/FFMQV variants exist as cdx: families. BLS is covered via canonical family with ellipticCurve parameter. |
| Pre-standard hybrid KEMs (§19 generic) | ❌ No | 3 | `x25519kyber768` (pre-FIPS 203), `p256mlkem768`, `composite-sig` (generic) — not in CycloneDX. (`x25519mlkem768` is in CycloneDX.) |
| ristretto255, decaf448 (§10) | ❌ No | 2 | Point-compression abstractions for Curve25519/448; no CycloneDX pattern defined. |
| Historical / legacy + SPDX-only (§20–§27) | ❌ No | 72 | Obscure historical ciphers, eSTREAM portfolio, legacy hashes, protocol containers. Many are in the SPDX list but absent from CycloneDX. |
| **Total not in CycloneDX registry** | | **162** | |

### Relationship to `cryptographic-parameters.md`

The `{placeholder}` parameters in Pattern values are individually documented in `cryptographic-parameters.md`, which records for each parameter: short description, type, canonical values, implementation notes, and which algorithms use it. Together, this table and `cryptographic-parameters.md` form a complete CycloneDX pattern reference: this table maps algorithm names to pattern strings; `cryptographic-parameters.md` defines what goes inside the `{…}` slots.
