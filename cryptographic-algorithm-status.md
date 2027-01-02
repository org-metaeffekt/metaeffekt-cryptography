# Cryptographic Algorithm Status and Alerts

> [!WARNING]  
> The content in this repository is aggregated with artificial intelligence (Claude and partially Gemini).
> There is absolutely no claim on completeness and correctness. All usages are at your own risk.

> Characteristics, status, and alerts derived from NIST and BSI publications.
> Algorithms and RNGs are expressed using the CycloneDX pattern notation extended with two
> wildcard conventions defined below.
>
> **Primary sources:** NIST SP 800-57 Pt 1 Rev 5 (May 2020; Rev 6 IPD Dec 2025) · SP 800-57 Pt 2 Rev 1 (May 2019) · SP 800-57 Pt 3 Rev 1 (Jan 2015) ·
> SP 800-107 Rev 1 · SP 800-131A Rev 3 (as cited by the NIST transition schedule of 2026-12-30; supersedes Rev 2) · SP 800-38 series ·
> SP 800-52 Rev 2 (Aug 2019, TLS) ·
> SP 800-56A Rev 3 · SP 800-56B/C · SP 800-90A Rev 1 (Rev 2 pre-draft 2025) · SP 800-90B · SP 800-132 · SP 800-135 ·
> SP 800-186 · SP 800-208 · FIPS 140-3 · FIPS 180-4 · FIPS 186-5 · FIPS 197 · FIPS 198-1 · FIPS 202 · FIPS 203/204/205 · FIPS 206 (in development) ·
> NSA CNSA 2.0 (PP-22-1338, Sep 2022) ·
> BSI TR-02102-1 v2026-01 (2026-01-23) · BSI TR-02102-2 v2026-01 (2026-01-27) ·
> BSI TR-02102-3 v2026-01 (2026-01-27) · BSI TR-02102-4 v2026-01 (2026-01-27) · BSI AIS 20/31 v3 (2022) ·
> NIST SP 800-227 (Sep 2025) · NIST Cryptographic Algorithm Transitions (schedule and status catalogue of 2026-12-30; supersedes the transition guidelines of SP 800-131A Rev 2 and IR 8547) · USG Follow-Up Joint Statement on Post-Quantum Cryptography (2026-12-30) ·
> ENISA "Post-Quantum Cryptography: Current state and quantum mitigation" v2 (May 2021)

---

## Notation

Standard CycloneDX pattern symbols apply throughout. Two extensions are used in this document only:

| Symbol | Meaning |
|:---|:---|
| `*` | Wildcard — the recommendation is agnostic to the value of this parameter; any conforming value is acceptable |
| `[v1\|v2]` | Enumeration — only these specific values are applicable to this recommendation (not an optional segment) |

Examples: `AES-[128|192|256]-*` — AES with any of the listed key sizes, any mode; `AES-*-ECB` — AES in ECB mode regardless of key size.

---

## Status Legend

| Symbol | Status | Meaning | NIST equivalent | BSI equivalent | CNSA equivalent | IETF equivalent | TCG equivalent |
|:---|:---|:---|:---|:---|:---|:---|:---|
| ✅ | **Mandatory** | Required; no Alternatives accepted | — | — | Required | MUST | Standard |
| ✅ | **Recommended** | Actively promoted for new Designs | Preferred acceptable | Empfohlen (Table entry) | — | SHOULD | Standard |
| ✓ | **Approved** | Acceptable; not actively promoted | Acceptable | — | — | MAY | Standard |
| ⚠ | **Conditional** | Approved only under stated Restrictions | Acceptable (restricted) | — | — | MUST- | — |
| 🔜 | **Transitional** | Acceptable until stated Deadline; migrate away | Deprecated (with date) | Until \<year\> | Transitional | — | — |
| ❌ | **Deprecated** | Must not be used in new Designs | Deprecated | Legacy | — | SHOULD NOT | Legacy |
| 🚫 | **Disallowed** | Must not be used at all | Disallowed | Not recommended | Not listed | MUST NOT | Legacy |
| ⊘ | **Not approved** | Not on the authority's list of approved algorithms; no status assigned | Not in the status catalogue | — | Not in CNSA 2.0 | — | — |
| ⊖ | **Not recommended** | Not endorsed, not forbidden; stated by the authority or following from a rule it states | — | Not recommended; below a stated minimum | — | — | — |
| ⏳ | **Pending** | No verdict yet: the authority has announced that it intends to include the object | — | Announced | — | — | — |
| ◌ | **Ambiguous** | No verdict: the authority treats the mechanism and its list should state this variant, but does not | — | Absent from the table of the mechanism | — | — | — |
| — | **Not addressed** | No verdict: the authority's documents do not mention the object | — | Not mentioned | — | — | — |
| 🚫 | **Broken** | Cryptographically compromised | — | — | — | — | — |

> **NIST cells.** The NIST column states the status for **new protection** (sign, encrypt, establish keys, derive) under the transition schedule of 2026-12-30, with the schedule in brackets where the status changes over time. NIST's term *acceptable* is shown as ✓ Approved. Processing of already protected data (verify, decrypt) follows the *legacy use* rule of the schedule and is recorded in the registry (`processing`).

---

## Comparing Authorities

This document compares cryptographic primitives against three authorities that issue
**algorithm-level** normative guidance: **NIST**, **BSI**, and **NSA CNSA 2.0**. Selected
tables additionally carry a **TCG** column reflecting the TCG Algorithm Registry (TPM 2.0)
classification — shown only where TCG registers the algorithm.

| Authority | Role | Document |
|:---|:---|:---|
| **NIST** | US civilian / federal | Transition schedule of 2026-12-30 (SP 800-131A Rev 3, status catalogue dataset 0.1.0), FIPS 197/180-4/186-5/202/203/204/205 |
| **BSI** | German / EU civilian | TR-02102-1 v2026-01 |
| **CNSA** | US military / National Security Systems | NSA CNSA 2.0 (PP-22-1338, Sep 2022) |
| **TCG** | Trusted Platform Module (TPM 2.0) ecosystem | TCG Algorithm Registry, Family "2.0" Level 00 Rev 1.35 |

> **TCG column conventions:**
> - **✓ Standard** — TCG Standard: mandatory in one or more TCG specifications
> - **❌ Legacy** — TCG Legacy: retained for compatibility only; reevaluate and migrate away
> - **—** — Assigned (registered without endorsement) or not in the registry. Also shown for
>   weak parameterizations of an otherwise-Standard algorithm: the TCG column reflects the
>   **algorithm-level** classification (e.g. ECDSA is TCG Standard irrespective of curve), which
>   is orthogonal to parameter strength. Curve-level TCG status appears in §5.1.

> **Why no IETF column at the algorithm level?** IETF rarely issues normative
> requirements at the primitive level — most IETF cryptographic RFCs either
> *specify* an algorithm (e.g., RFC 8017 for RSA, RFC 5869 for HKDF) without
> mandating its use, or are *informational* (RFC 6151 for MD5, RFC 6194 for SHA-1).
> Where IETF does tabulate algorithm requirements (RFC 9142 for SSH, RFC 8221/8247
> for IPsec, RFC 9904 and the IANA registry for DNSSEC, RFC 8945 for TSIG), the scope is *protocol-level*
> and is documented in [`cryptographic-protocol-status.md`](cryptographic-protocol-status.md)
> instead.

> **CNSA 2.0 column conventions:**
> - **✅ Mandatory** — explicitly named in CNSA 2.0 as the required algorithm and parameter set
> - **✓ Approved (…)** — acceptable in CNSA 2.0 contexts within the stated limit (e.g. "AES-256 only")
> - **🔜 Transitional / Until \<year\>** — permitted only during the transition window; will be replaced by PQC
> - **🚫 Disallowed** — a parameter set or variant that CNSA 2.0 excludes (not permitted for NSS use)
> - **— Not in CNSA 2.0** — the algorithm is not part of the CNSA 2.0 suite; no posture is recorded
> - **—** — no CNSA position (out-of-scope: e.g., non-cryptographic checksums, password hashes)

---

## 1. Symmetric Encryption

### 1.1 Block Cipher Key Length

| Pattern | Security | NIST | BSI | CNSA | TCG | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|:---|
| `AES-256-*` | 256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.1) | ✓ Approved (AES-256 only) | ✓ Standard | FIPS 197; SP 800-57; BSI TR-02102-1 §3.3; CNSA 2.0 | CNSA 2.0 mandates AES-256 only |
| `AES-[128\|192]-*` | 128–192 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.1) | 🚫 Disallowed | ✓ Standard | FIPS 197; SP 800-57; BSI TR-02102-1 §3.3 | NIST/BSI accept; CNSA 2.0 only allows AES-256 |
| `CAMELLIA-[128\|256]-*` | 128–256 bit | ⊘ Not approved | — Not addressed (named in neither TR-02102-1 nor TR-02102-2) | ⊘ Not approved | — | ISO/IEC 18033-3; RFC 3713 | Not in TR-02102-1 Table 3.1 (only AES listed) and not named in TR-02102-2. Not in NIST FIPS or CNSA list |
| `3DES-*` | ≤112 bit | 🚫 Disallowed | — Not addressed in TR-02102-1 | ⊘ Not approved | ❌ Legacy | SP 800-131A Rev 2 §2 | Disallowed for encryption after 2023; 64-bit block causes birthday-bound issues at ≥ 2³² blocks |
| `DES-*` | 56 bit | 🚫 Broken | — Not addressed in TR-02102-1 | ⊘ Not approved | — | SP 800-131A Rev 2 | Cryptographically broken |
| `RC2-*` | ≤128 bit | 🚫 Disallowed | — Not addressed in TR-02102-1 | ⊘ Not approved | — | SP 800-131A Rev 2 | Legacy only; no new use |
| `RC4-*` | — | 🚫 Disallowed | — Not addressed in TR-02102-1 | ⊘ Not approved | — | SP 800-131A Rev 2; RFC 7465 | Stream cipher; statistically weak; banned in TLS |
| `IDEA-*` | 128 bit | ❌ Deprecated | — Not addressed in TR-02102-1 | ⊘ Not approved | — | BSI | Not NIST/FIPS approved; BSI removed |
| `Blowfish-*` | ≤448 bit | ❌ Deprecated | — Not addressed in TR-02102-1 | ⊘ Not approved | — | — | 64-bit block; birthday bound vulnerable |

> ⚠ **3DES birthday bound:** With a 64-bit block, collisions become probable after ~2³² (4 GB) encrypted blocks under the same key. NIST disallowed 3DES for all new encryption effective 2024. Existing uses must migrate.

### 1.2 Block Cipher Modes

| Pattern | Security | NIST | BSI | CNSA | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `AES-[128\|192\|256]-GCM` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38D; BSI TR-02102-1 §3.3; CNSA 2.0 | AEAD; preferred for authenticated encryption; CNSA 2.0 mandates AES-256 |
| `AES-[128\|192\|256]-CCM` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38C; BSI TR-02102-1 | AEAD; suitable for constrained environments |
| `AES-[128\|192\|256]-GCM-SIV` | 128–256 bit | ⊘ Not approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) | RFC 8452; BSI TR-02102-1 | Nonce-misuse resistant; deterministic AEAD |
| `AES-[128\|192\|256]-CTR` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38A | No authentication; counter must never repeat with same key |
| `AES-[128\|192\|256]-CBC` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38A; BSI TR-02102-1 | Requires unpredictable (pseudorandom) IV; no integrity protection |
| `AES-[128\|192\|256]-CFB[128]` | 128–256 bit | ✓ Approved | ◌ Ambiguous (TR-02102-1 v2026-01 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38A | IV must be unique; not in BSI TR-02102-1 Table 3.2; rarely preferred over CTR |
| `AES-[128\|192\|256]-OFB` | 128–256 bit | ✓ Approved | ◌ Ambiguous (TR-02102-1 v2026-01 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38A | IV must be unique; not in BSI TR-02102-1 Table 3.2; malleable without MAC |
| `AES-[128\|192\|256]-XTS` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.1) | ✓ Approved (AES-256 only) | SP 800-38E; IEEE 1619 | **Storage encryption only**; BSI TR-02102-1 §3.1.2 acknowledges XTS-AES for disk encryption with caveats (pattern leakage across snapshots); not in Table 3.2 general modes |
| `AES-[128\|192\|256]-ECB` | 128–256 bit | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §3.1.1) | ✓ Approved (AES-256 only) | SP 800-38A | Deterministic; reveals identical blocks; not in BSI TR-02102-1 Table 3.2 (recommended modes); prohibited for multi-block use |
| `AES-KW-[128\|192\|256]` | 128–256 bit | ✓ Approved | — Not addressed in TR-02102-1 | — Not in CNSA 2.0 | SP 800-38F | Key-wrapping only; not a general encryption mode. KW/KWP recommended for key wrapping per BSI §3.3 |
| `ChaCha20-Poly1305` | 256 bit | ⊘ Not approved | ⊖ Not recommended (TR-02102-1 v2026-01 §3.2: no dedicated stream ciphers recommended) | ⊘ Not approved | RFC 8439 | AEAD; constant-time; preferred when AES-NI unavailable. TR-02102-1 §3.2 recommends no dedicated stream ciphers; TR-02102-2 does not name ChaCha20. Not in NIST FIPS approved list; not in CNSA 2.0 |

> ⚠ **GCM IV uniqueness:** IV reuse under AES-GCM with the same key allows full key recovery. Use 96-bit random IVs with a CSPRNG, or a deterministic counter with strict uniqueness guarantees. After 2³² random IVs, collision probability exceeds 2⁻³² — implement rekey policies. (SP 800-38D §8.3)

> ⚠ **CBC IV:** The IV for AES-CBC **must be unpredictable** (generated by an approved CSPRNG before each encryption). A predictable or reused IV enables chosen-plaintext attacks (BEAST). (SP 800-38A §B.2)

> ⚠ **Authentication:** CBC, CTR, CFB, and OFB provide **no integrity or authenticity**. Always pair with an approved MAC (HMAC or GMAC) or use an AEAD mode.

### 1.3 Tag Length (AEAD)

| Pattern | Security | NIST | BSI | CNSA | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `AES-*-GCM[-128]` | 128-bit tag | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38D; BSI TR-02102-1; RFC 5116 | Full 128-bit tag required for general use |
| `AES-*-GCM-96` | 96-bit tag | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38D §5.2.1.2 | Permitted only for specific protocols (IPsec, TLS); verify protocol allows truncation |
| `AES-*-GCM-[32\|64]` | 32–64-bit tag | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) | SP 800-38D | Forgery probability too high for general use. BSI §3.1.2 / §5.2 strongly discourages short GCM/GMAC tags |

---

## 2. Hash Functions

| Pattern | Output | Security | NIST | BSI | CNSA | TCG | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|:---|:---|
| `SHA-384` | 384 bit | 192 bit | ✓ Approved (FIPS 180-4) | ✅ Recommended (TR-02102-1 Table 4.1) | ✓ Approved (SHA-384 mandatory; SHA-512 acceptable) | ✓ Standard | FIPS 180-4; CNSA 2.0 | CNSA 2.0 mandates SHA-384 for general use |
| `SHA-512` | 512 bit | 256 bit | ✓ Approved (FIPS 180-4) | ✅ Recommended (TR-02102-1 Table 4.1) | ✓ Approved | — | FIPS 180-4 | Acceptable in CNSA 2.0 contexts; SHA-384 preferred |
| `SHA-256` | 256 bit | 128 bit | ✓ Approved (FIPS 180-4) | ✅ Recommended (TR-02102-1 Table 4.1) | 🚫 Disallowed | ✓ Standard | FIPS 180-4; BSI TR-02102-1 | Minimum for NIST/BSI; CNSA 2.0 mandates SHA-384 |
| `SHA-512/256` | 256 bit | 256 bit | ✓ Approved (FIPS 180-4) | ✅ Recommended (TR-02102-1 Table 4.1) | 🚫 Disallowed | — | FIPS 180-4 | Truncated SHA-512; efficient on 64-bit |
| `SHA3-[256\|384\|512]` | 256–512 bit | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 4.1) | ⊘ Not approved | — | FIPS 202; BSI TR-02102-1 | Structurally independent of SHA-2; CNSA 2.0 only specifies SHA-2 |
| `SHAKE128` | variable | 128 bit | ✓ Approved | — Not addressed in TR-02102-1 | ⊘ Not approved | — | FIPS 202 | XOF; use ≥ 32-byte (256-bit) output for 128-bit security; SHAKE128 not in BSI TR-02102-1 Table 4.1 |
| `SHAKE256` | variable | 256 bit | ✓ Approved | — Not addressed in TR-02102-1 | ⊘ Not approved | — | FIPS 202 | XOF; use ≥ 64-byte (512-bit) output for 256-bit security; SHAKE256 not in BSI TR-02102-1 Table 4.1 |
| `BLAKE2b-[256\|384\|512]` | variable | 128–256 bit | ⊘ Not approved | — Not addressed in TR-02102-1 | ⊘ Not approved | — | — | Not in NIST FIPS, BSI TR-02102-1, or CNSA list |
| `BLAKE3` | variable | 128 bit | ⊘ Not approved | — Not addressed in TR-02102-1 | ⊘ Not approved | — | — | Not yet in NIST or BSI formal guidance |
| `SHA-224` | 224 bit | 112 bit | ❌ Deprecated (deprecated through 2030, disallowed from 2031) | ◌ Ambiguous (TR-02102-1 v2026-01 Table 4.1) | 🚫 Disallowed | — | FIPS 180-4; SP 800-131A | 112-bit security; acceptable through 2030; disallowed from 2031 per SP 800-131A Rev 3 IPD; prefer SHA-256 for new designs. BSI requires ≥120-bit security (240-bit hash output); SHA-224 not in TR-02102-1 Table 4.1 |
| `SHA-1` | 160 bit | 69 bit (collision) | ❌ Deprecated (deprecated through 2030, disallowed from 2031) | 🚫 Disallowed (TR-02102-1 Remark 4.2) | 🚫 Disallowed | ❌ Legacy | SP 800-131A Rev 2 §9; BSI TR-02102-1 | **Disallowed for signatures, certificates, and collision-resistance** since 2013. Permitted only for HMAC-SHA-1 at legacy 112-bit security level through 2030 (NIST only). BSI: should never be used |
| `MD5` | 128 bit | — | 🚫 Broken | — Not addressed in TR-02102-1 | ⊘ Not approved | — | SP 800-131A; RFC 6151 | Collision attacks demonstrated; disallowed for all security purposes. MD5 not mentioned in BSI TR-02102-1 |
| `MD4` | 128 bit | — | 🚫 Broken | — Not addressed in TR-02102-1 | ⊘ Not approved | — | — | Broken |

> ⚠ **SHA-1 collision:** SHAttered attack (2017) demonstrated SHA-1 collisions at cost of ~2⁶³·¹ SHA-1 compressions. SHA-1 is fully deprecated for any collision-resistance use. NIST certificates with SHA-1 expired or were revoked by 2019.

---

## 3. Message Authentication Codes (MAC)

| Pattern | Security | NIST | BSI | CNSA | TCG | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|:---|
| `HMAC-[SHA-384\|SHA-512]` | 192–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 5.1) | ✓ Approved (HMAC-SHA-384/512 only) | ✓ Standard | FIPS 198-1; SP 800-107; BSI TR-02102-1 | CNSA-compatible since SHA-384/512 are |
| `HMAC-SHA-256` | 128 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 5.1) | ✓ Approved (HMAC-SHA-384/512 only) | ✓ Standard | FIPS 198-1; SP 800-107 | NIST/BSI accept; CNSA mandates SHA-384 |
| `HMAC-[SHA3-256\|SHA3-384\|SHA3-512]` | 128–256 bit | ✓ Approved | ✅ Recommended | ✓ Approved (HMAC-SHA-384/512 only) | ✓ Standard | FIPS 198-1; FIPS 202 | CNSA does not include SHA-3 |
| `HMAC-SHA-256[-128]` | 128 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 5.1) | ✓ Approved (HMAC-SHA-384/512 only) | ✓ Standard | SP 800-107 | Truncated HMAC; output ≥ 128 bits |
| `AES-[128\|192\|256]-CMAC` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 5.1) | — Not in CNSA 2.0 | — | SP 800-38B; FIPS 198-1; BSI TR-02102-1 | Preferred MAC when HMAC is impractical (hardware AES available); CNSA mandates AES-256 |
| `KMAC128` | 128 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 5.1) | — Not in CNSA 2.0 | — | SP 800-185 | CNSA does not include Keccak-based MACs |
| `KMAC256` | 256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 5.1) | — Not in CNSA 2.0 | — | SP 800-185 | CNSA does not include Keccak-based MACs |
| `Poly1305` | 128 bit | ⚠ Conditional | — Not in TR-02102-1 | — Not in CNSA 2.0 | — | RFC 8439 | One-time MAC; secure only as part of ChaCha20-Poly1305 or AES-Poly1305; not standalone. Poly1305 is named in neither TR-02102-1 nor TR-02102-2 |
| `HMAC-SHA-1` | 112 bit | ❌ Deprecated (deprecated through 2030, disallowed from 2031) | ✅ Recommended (TR-02102-1 Table 5.1) | ✓ Approved (HMAC-SHA-384/512 only) | ❌ Legacy | SP 800-131A Rev 2 | Permitted through 2030 for legacy; 112-bit security minimum. **BSI: no longer recommended** |
| `HMAC-MD5` | — | 🚫 Broken | ✅ Recommended (TR-02102-1 Table 5.1) | ✓ Approved (HMAC-SHA-384/512 only) | — | SP 800-131A | MD5 key-size weakness exploitable; disallowed |
| `CBC-MAC-*` | — | ❌ Deprecated | — Not in TR-02102-1 | — Not in CNSA 2.0 | — | SP 800-38B | Variable-length input attacks; superseded by CMAC |
| `AES-*-GMAC` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table 5.1) | — Not in CNSA 2.0 | — | SP 800-38D | AES-GCM with empty plaintext; inherits GCM IV-uniqueness requirement strictly. GMAC is in BSI Table 5.1 as recommended MAC |

> ⚠ **Truncated MAC:** Truncated HMAC output must be ≥ 128 bits per SP 800-107 §5.3.4. Shorter tags (e.g., 96-bit) require explicit approval and protocol binding.

---

## 4. Key Encapsulation

| Pattern | Security | NIST | BSI | CNSA | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `RSAES-OAEP-[3072\|4096]-SHA-384-MGF1` | 128–150+ bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.2) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) | SP 800-56B Rev 2; FIPS 186-5; BSI TR-02102-1; CNSA 2.0 | CNSA 2.0: transitional with RSA-3072+ and SHA-384 only |
| `RSAES-OAEP-[3072\|4096]-[SHA-256\|SHA-512]-MGF1` | 128–150+ bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.2) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) | SP 800-56B Rev 2; FIPS 186-5; BSI TR-02102-1 | CNSA mandates SHA-384 |
| `RSAES-OAEP-2048-*` | 112 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §2.3.2: n of at least 3000 bits) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) | SP 800-56B Rev 2; FIPS 186-5 | CNSA requires ≥3072 bits. BSI requires ≥3000-bit RSA (§2.3.2) |
| `RSAES-PKCS1-[2048\|3072\|4096]` | ≤112 bit | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §1.5) | ⊘ Not approved | SP 800-131A Rev 2; FIPS 186-5 | PKCS#1 v1.5 encryption **disallowed for new use** (Bleichenbacher oracle; not IND-CCA2); legacy decryption only with caution. PKCS#1v1.5 padding explicitly not recommended by BSI (§1.5) |
| `ECIES-[P-256\|P-384\|P-521]-*` | 128–192 bit | ⊘ Not approved | ◌ Ambiguous (TR-02102-1 v2026-01 Table B.3) | ⊘ Not approved | BSI TR-02102-1 §2.3.4, Table B.3 | Hybrid encryption; use ECDH + KDF + AEAD; not in CNSA suite. BSI recommends ECIES (§2.3.4) with the Brainpool curves of Table B.3; TR-02102-2 allows the NIST curves for TLS only |

> ⚠ **RSAES-PKCS1 (v1.5):** The Bleichenbacher '98 attack and its variants (ROBOT 2017, Lucky Thirteen) allow ciphertext forgery and plaintext recovery. Disallowed for new implementations. Constant-time decryption with rejection of malformed messages is required even in legacy modes.

### 4.1 ML-KEM (FIPS 203)

| Pattern | NIST Level | Security (classical / quantum) | NIST | BSI | CNSA | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `ML-KEM-512` | 1 | 128 / 128 bit | ✓ Approved (FIPS 203) | ◌ Ambiguous (TR-02102-1 v2026-01 Table 2.7) | 🚫 Disallowed | BSI Table 2.7 lists only ML-KEM-768 and ML-KEM-1024 (Categories 3 and 5) and makes no statement on ML-KEM-512; CNSA mandates ML-KEM-1024 |
| `ML-KEM-768` | 3 | 192 / 192 bit | ✓ Approved (FIPS 203) | ✅ Recommended (TR-02102-1 Table 2.7) | 🚫 Disallowed | NIST default recommendation; BSI requires hybrid with classical KEM until 2031; CNSA mandates ML-KEM-1024 |
| `ML-KEM-1024` | 5 | 256 / 256 bit | ✓ Approved (FIPS 203) | ✅ Recommended (TR-02102-1 Table 2.7) | ✓ Approved (ML-KEM-1024 only) | CNSA 2.0 mandates this parameter set; BSI requires hybrid with classical KEM |

> ⚠ **Hybrid deployment:** Until ML-KEM implementations have accrued operational confidence, deploy as **hybrid** with a classical key exchange (X25519 or P-256). The TLS 1.3 hybrid scheme `X25519MLKEM768` is defined in `draft-ietf-tls-hybrid-design` and is the current recommendation. The combiner is simple concatenation fed into the TLS 1.3 HKDF key schedule (`{hybridKemCombiner}=concat`).

---

## 5. Key Agreement

| Pattern | Security | NIST | BSI | CNSA | TCG | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|:---|
| `ECDH-P-384` | 192 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.6) | 🔜 Until 2030 (P-384 only; transitional) | ✓ Standard | SP 800-56A Rev 3; FIPS 186-5; BSI TR-02102-1 §2.3.6; CNSA 2.0 | CNSA 2.0 transitional; will be replaced by ML-KEM-1024 |
| `ECDH-P-256` | 128 bit | ❌ Deprecated (deprecated through 2027, disallowed from 2028) | 🔜 Until 2031 (TR-02102-1 §2.3.6) | 🚫 Disallowed (CNSA 2.0 permits ECDH only with P-384) | ✓ Standard | SP 800-56A Rev 3; FIPS 186-5; BSI TR-02102-1 §2.3.6 | CNSA mandates P-384 only |
| `ECDH-P-521` | 260 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.6) | 🚫 Disallowed (CNSA 2.0 permits ECDH only with P-384) | ✓ Standard | SP 800-56A Rev 3; FIPS 186-5; BSI TR-02102-1 §2.3.6 | CNSA mandates P-384 only |
| `ECDH-[brainpoolP256r1\|brainpoolP384r1\|brainpoolP512r1]` | 128–256 bit | ⚠ Conditional (SP 800-186 App. H.1; IG C.A) | 🔜 Until 2031 (TR-02102-1 §2.3.6) | ⊘ Not approved | ✓ Standard | BSI TR-02102-1 §2.3.6 | BSI-preferred alternative to NIST curves; not in NIST FIPS or CNSA |
| `ECDH-[Curve25519\|X25519]` | 128 bit | ⊘ Not approved | — Not addressed (TR-02102-1 and TR-02102-2 v2026-01) | ⊘ Not approved | ✓ Standard | SP 800-186; RFC 7748 | Constant-time; default in TLS 1.3; not in CNSA. Curve25519/X25519 not in BSI TR-02102-1 or Table B.3 |
| `ECDH-[Curve448\|X448]` | 224 bit | ⊘ Not approved | — Not addressed (TR-02102-1 and TR-02102-2 v2026-01) | ⊘ Not approved | ✓ Standard | SP 800-186; RFC 7748 | 224-bit security. Curve448/X448 not in BSI TR-02102-1 or Table B.3 |
| `FFDH-[ffdhe3072\|ffdhe4096\|ffdhe6144\|ffdhe8192]` | 128–192 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.5) | ⊘ Not approved | — | SP 800-56A; RFC 7919; BSI TR-02102-1; CNSA 2.0 | CNSA 2.0 transitional with DH ≥3072 |
| `FFDH-ffdhe2048` | 112 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §2.3.5) | ⊘ Not approved | — | SP 800-57; SP 800-56A | 112-bit security; CNSA requires ≥3072. 2048 < BSI 3000-bit DH minimum |
| `FFDH-[1024\|1536]` | <112 bit | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §2.3.5) | ⊘ Not approved | — | SP 800-131A Rev 2 | Logjam attack; disallowed |
| `ECDH-secp256k1` | 128 bit | ⚠ Conditional (SP 800-186 App. H.2: blockchain applications) | ◌ Ambiguous (TR-02102-1 v2026-01 Table B.3) | 🔜 Until 2030 (P-384 only; transitional) | — | — | Not in NIST SP 800-186; used in blockchain only. secp256k1 not in BSI Table B.3 recommended curves |

> ⚠ **Ephemeral key agreement:** Static (non-ephemeral) ECDH and DH provide no forward secrecy. SP 800-56A requires ephemeral keys for forward-secret key establishment. TLS 1.3 mandates ECDHE or DHE.

### 5.1 Approved elliptic Curves (SP 800-186)

SP 800-186 (February 2023) specifies the complete catalogue of NIST-approved elliptic curve domain parameters. The table below summarises security strength, approval status, and allowed usage:

#### Weierstrass prime Curves (FIPS 186-5 primary curves)

| Curve | Also known as | Security strength | ECDH | ECDSA / EdDSA | TCG | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| P-192 | secp192r1 | 96-bit | 🚫 Disallowed | 🚫 Disallowed | — | Disallowed for new use; legacy use for processing only |
| P-224 | secp224r1 | 112-bit | ❌ Deprecated | ❌ Deprecated | — | Schedule of 2026-12-30: deprecated through 2027, disallowed from 2028 |
| P-256 | secp256r1, prime256v1 | 128-bit | ❌ Deprecated | ❌ Deprecated | ✓ Standard | Most widely deployed; TLS 1.3 mandatory curve. Schedule of 2026-12-30: deprecated through 2027, disallowed from 2028 |
| P-384 | secp384r1 | 192-bit | ✓ Approved | ✓ Approved | ✓ Standard | Required for NSS / CNSA 1.0; NSA baseline. Schedule of 2026-12-30: acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033 |
| P-521 | secp521r1 | 260-bit | ✓ Approved | ✓ Approved | — | Highest NIST prime curve security. Schedule of 2026-12-30: acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033 |

#### Montgomery Curves (SP 800-186 §3.2.2)

| Curve | Form | Cofactor h | Security | ECDH | Notes |
|:---|:---|:---|:---|:---|:---|
| Curve25519 | By = x³ + Ax² + x; A=486662, B=1 | 8 | 128-bit | ⊘ Not approved | Used as X25519 (RFC 7748); constant-time. Specified in SP 800-186, but no key agreement on it is in the NIST status catalogue |
| Curve448 | By = x³ + Ax² + x; A=156326, B=1 | 4 | 224-bit | ⊘ Not approved | Used as X448 (RFC 7748); 224-bit security. Specified in SP 800-186, but no key agreement on it is in the NIST status catalogue |

#### Twisted Edwards Curves (SP 800-186 §3.2.3)

| Curve | Form | Cofactor h | Security | Signature | Notes |
|:---|:---|:---|:---|:---|:---|
| Edwards25519 | ax² + y² = 1 + dx²y²; a=−1, d=−121665/121666 | 8 | 128-bit | ❌ Deprecated (Ed25519) | Birationally equivalent to Curve25519; deterministic signing. Schedule of 2026-12-30: deprecated through 2027, disallowed from 2028 |
| Edwards448 | ax² + y² = 1 + dx²y²; a=1, d=−39081 | 4 | 224-bit | ✓ Approved (Ed448) | Birationally equivalent to Curve448. Schedule of 2026-12-30: acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033 |

#### Binary Curves (SP 800-186 §3.3; all deprecated)

All K-series and B-series binary curves (K-163, K-233, K-283, K-409, K-571, B-163, B-233, B-283, B-409, B-571) defined in earlier FIPS 186 editions are **deprecated** in SP 800-186. They are not approved for new implementations due to implementation complexity and side-channel concerns. Under the schedule of 2026-12-30, K-163 and B-163 are disallowed, K/B-233 and K/B-283 are deprecated through 2027 and disallowed from 2028, and K/B-409 and K/B-571 are deprecated through 2032 and disallowed from 2033.

#### Additional Curves (SP 800-186, Appendix H)

| Curve family | Approval status | Notes |
|:---|:---|:---|
| Brainpool curves (brainpoolP256r1, brainpoolP384r1, brainpoolP512r1, brainpoolP512t1, …) | ✓ Approved (SP 800-186 Appx H.1) | BSI-mandated alternative; may be used with NIST-approved schemes; not in FIPS 186-5 primary list |
| secp256k1 | ⚠ Conditional (SP 800-186 Appx H.2) | Allowed for blockchain-related applications; in an approved mode only within ECDSA under FIPS 140-3 IG C.A (CAVP-tested approved curve present, Security Policy restricts use to blockchain applications) |

### 5.2 Key Establishment Scheme Taxonomy (SP 800-56A Rev.3)

SP 800-56A Rev.3 (April 2018) organises key establishment schemes by the number of key-establishment transactions (i and j) and static/ephemeral roles (s/e). The `C(i,e;j,s)` notation counts: i ephemeral + j static contributions per party.

| Scheme | Description | Forward secrecy | NIST status |
|:---|:---|:---|:---|
| C(2e, 0s) — Full ephemeral | Both parties contribute only ephemeral keys | ✅ Full FS | Approved (SP 800-56A §6.2) |
| C(1e, 1s) — Ephemeral + static | One ephemeral + one static key per party | ✅ Partial FS | Approved (SP 800-56A §6.2) |
| C(0e, 2s) — Full static | Both parties use only static keys | ❌ No FS | Approved for specific uses; SP 800-57 deprecates for new TLS use |
| C(1e, 0s) — One-pass ephemeral | Initiator-only ephemeral; no static | Limited | Approved for specific contexts |

#### Approved FFC (MODP) Groups for IKE (SP 800-56A Rev.3, Table 25)

| Group | Prime size | Security | NIST |
|:---|:---|:---|:---|
| MODP-2048 | 2048 bit | 112-bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) |
| MODP-3072 | 3072 bit | 128-bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) |
| MODP-4096 | 4096 bit | 140-bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) |
| MODP-6144 | 6144 bit | 152-bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) |
| MODP-8192 | 8192 bit | 192-bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) |

> The groups of RFC 5114 (IKE groups 22, 23 and 24; FIPS 186-type domain parameters) and all groups below 2048 bits are 🚫 Disallowed. The USG joint statement of 2026-12-30 names the deprecated Diffie-Hellman groups among the algorithms to mitigate immediately.

#### Approved FFC named Groups for TLS (SP 800-56A Rev.3, Table 26 / RFC 7919)

| Group | Prime size | Security | NIST |
|:---|:---|:---|:---|
| ffdhe2048 | 2048 bit | 112-bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) |
| ffdhe3072 | 3072 bit | 128-bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) |
| ffdhe4096 | 4096 bit | 140-bit | ✓ Approved |
| ffdhe6144 | 6144 bit | 152-bit | ✓ Approved |
| ffdhe8192 | 8192 bit | 192-bit | ✓ Approved |

> ℹ **Key confirmation:** SP 800-56A §5.9 requires MAC-based key confirmation when assurance of possession of shared secret is needed. Acceptable MAC algorithms: HMAC, CMAC, KMAC. Minimum MacTagBits ≥ 64. The MAC key is derived from the shared secret, not reused.

> ℹ **ECC CDH cofactor primitive:** For curves with cofactor h > 1 (Curve25519 h=8, Curve448 h=4, Edwards25519 h=8, Edwards448 h=4), the ECC CDH primitive must multiply the scalar by the cofactor: Z = h·dA·QB. This prevents small-subgroup attacks. SP 800-56A Rev.3 §5.7.1.2.

---

## 6. Digital Signatures

### 6.1 Classical Signatures

| Pattern | Security | NIST | BSI | CNSA | TCG | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|:---|
| `ECDSA-P-384-SHA-384` | 192 bit | ✓ Approved | 🔜 Until 2035 (TR-02102-1 §5.3.3) | 🔜 Until 2035 (P-384 + SHA-384 only; transitional) | ✓ Standard | FIPS 186-5; SP 800-57; BSI TR-02102-1 §5.3.3; CNSA 2.0 | CNSA 2.0 transitional; will be replaced by ML-DSA-87 |
| `ECDSA-P-256-[SHA-256\|SHA-384\|SHA-512]` | 128 bit | ❌ Deprecated (deprecated through 2027, disallowed from 2028) | 🔜 Until 2035 (TR-02102-1 §5.3.3) | 🚫 Disallowed (CNSA 2.0 permits ECDSA only with P-384) | ✓ Standard | FIPS 186-5; SP 800-57; BSI TR-02102-1 §5.3.3 | CNSA mandates P-384 only |
| `ECDSA-P-521-[SHA-256\|SHA-384\|SHA-512]` | 260 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2035 (TR-02102-1 §5.3.3) | 🚫 Disallowed (CNSA 2.0 permits ECDSA only with P-384) | ✓ Standard | FIPS 186-5; SP 800-57; BSI TR-02102-1 §5.3.3 | CNSA mandates P-384 only |
| `ECDSA-P-384-[SHA-256\|SHA-512]` | 192 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2035 (TR-02102-1 §5.3.3) | 🔜 Until 2035 (P-384 + SHA-384 only; transitional) | ✓ Standard | FIPS 186-5; SP 800-57 | CNSA mandates SHA-384 with P-384 |
| `ECDSA-[brainpoolP256r1\|brainpoolP384r1\|brainpoolP512r1]-*` | 128–256 bit | ⚠ Conditional (SP 800-186 App. H.1; IG C.A) | 🔜 Until 2035 (TR-02102-1 §5.3.3) | ⊘ Not approved | ✓ Standard | BSI TR-02102-1 §5.3.3 | BSI-preferred alternative; not in NIST FIPS or CNSA |
| `EdDSA-Ed25519` | 128 bit | ❌ Deprecated (deprecated through 2027, disallowed from 2028) | — Not in TR-02102-1 | ⊘ Not approved | — | FIPS 186-5; RFC 8032 | Deterministic; immune to k-reuse; not in CNSA. EdDSA not in BSI TR-02102-1; BSI recommends ECDSA, ECKDSA/ECKCDSA, ECGDSA |
| `EdDSA-Ed448` | 224 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | — Not in TR-02102-1 | ⊘ Not approved | — | FIPS 186-5; RFC 8032 | Deterministic; immune to k-reuse; not in CNSA. EdDSA not in BSI TR-02102-1; BSI recommends ECDSA, ECKDSA/ECKCDSA, ECGDSA |
| `RSASSA-PSS-[3072\|4096\|7680\|15360]-SHA-384-*` | 128–256 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2035 (TR-02102-1 §5.3.1) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) | ✓ Standard | FIPS 186-5; SP 800-131A; BSI TR-02102-1 §5.3.1; CNSA 2.0 | CNSA 2.0 transitional with RSA-3072+ and SHA-384 |
| `RSASSA-PSS-[3072\|4096\|7680\|15360]-[SHA-256\|SHA-512]-*` | 128–256 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2035 (TR-02102-1 §5.3.1) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) | ✓ Standard | FIPS 186-5; SP 800-131A | CNSA mandates SHA-384 |
| `RSASSA-PSS-2048-[SHA-256\|SHA-384\|SHA-512]-*` | 112 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §5.3.1: n of at least 3000 bits) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) | ✓ Standard | SP 800-131A Rev 2; SP 800-57 | CNSA requires ≥3072 bits. BSI requires ≥3000-bit RSA (§5.3.1) |
| `RSASSA-PKCS1-[3072\|4096]-[SHA-256\|SHA-384\|SHA-512]` | 128–150+ bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §1.5) | ⊘ Not approved | ✓ Standard | FIPS 186-5 | PKCS#1 v1.5 **removed from FIPS 186-5 for new signing**; CNSA mandates PSS. PKCS#1v1.5 padding not recommended by BSI (§1.5, §5.3.1); use EMSA-PSS |
| `RSASSA-PKCS1-2048-*` | 112 bit | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §1.5) | ⊘ Not approved | ✓ Standard | FIPS 186-5; SP 800-131A | New signing disallowed per FIPS 186-5 |
| `DSA-[2048\|3072]-[SHA-256\|SHA-384\|SHA-512]` | 112–128 bit | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §5.3.2: p of at least 3000 bits; DSA-3072 recommended until 2029) | ⊘ Not approved | — | FIPS 186-5 §3.7 | DSA **removed from FIPS 186-5** for new use (2023) |
| `ECDSA-[P-192\|secp192r1]` | 96 bit | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §5.3.3: q of at least 250 bits) | ⊘ Not approved | — | SP 800-131A Rev 2; FIPS 186-5 | Disallowed after 2013. P-192 below BSI 250-bit EC minimum |
| `DSA-1024-*` | 80 bit | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §5.3.2: p of at least 3000 bits; DSA-3072 recommended until 2029) | ⊘ Not approved | — | SP 800-131A Rev 2 | Disallowed after 2013. 1024 < 3000-bit BSI minimum |
| `RSASSA-*-1024-*` | 80 bit | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §1.5) | ⊘ Not approved | — | SP 800-131A Rev 2 | Disallowed after 2013 |

> ⚠ **ECDSA nonce reuse:** ECDSA is catastrophically vulnerable to k (nonce) reuse — reusing k for two signatures with the same key exposes the private key directly. Use an RFC 6979 deterministic nonce or an approved CSPRNG per signing operation.

> ⚠ **EdDSA hedged signing:** EdDSA is deterministic by design, which eliminates k-reuse risk but makes it vulnerable to fault injection (single-fault differential). Use hedged mode (rfc8032 §5.1 with randomizer) in hardware implementations or when fault attacks are a concern.

### 6.2 ML-DSA digital Signatures (FIPS 204)

| Pattern | NIST Level | Security | NIST | BSI | CNSA | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `ML-DSA-44` | 2 | 128 bit | ✓ Approved (FIPS 204) | ◌ Ambiguous (TR-02102-1 v2026-01 Table 5.7) | 🚫 Disallowed | Smallest signatures (2420 B); CNSA mandates ML-DSA-87. BSI Table 5.7 lists only ML-DSA-65 and ML-DSA-87 and makes no statement on ML-DSA-44 |
| `ML-DSA-65` | 3 | 192 bit | ✓ Approved (FIPS 204) | ✅ Recommended (TR-02102-1 Table 5.7) | 🚫 Disallowed | Balanced; NIST recommends; CNSA mandates ML-DSA-87 |
| `ML-DSA-87` | 5 | 256 bit | ✓ Approved (FIPS 204) | ✅ Recommended (TR-02102-1 Table 5.7) | ✓ Approved (ML-DSA-87 only) | CNSA 2.0 mandates this parameter set for general signing |
| `ML-DSA-[44\|65\|87]-(deterministic)` | — | — | ✓ Approved | ◌ Ambiguous (TR-02102-1 v2026-01 Table 5.7) | ✓ Approved (ML-DSA-87 only) | Deterministic mode vulnerable to fault attacks; use hedged mode |
| `ML-DSA-[44\|65\|87]-(hedged)` | — | — | ✓ Approved | ✅ Recommended | ✓ Approved (ML-DSA-87 only) | FIPS 204 §5.2 hedged mode; fault-attack resistant; CNSA only at Level 5 |

> ⚠ **ML-DSA constant-time requirement:** Non-constant-time implementations of `SampleInBall` and the τ non-zero position sampling leak information about the signing key. All ML-DSA implementations must sample in constant time with respect to secret inputs. (NIST PQC Forum, Jan 2026)

### 6.3 SLH-DSA digital Signatures (FIPS 205)

| Pattern | NIST Level | Security | NIST | BSI | CNSA | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `SLH-DSA-SHA2-128s` | 1 | 128 bit | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved | Small signatures (7856 B); slow signing; CNSA does not include SLH-DSA. BSI requires Category 3 minimum; only 192/256 parameter sets listed |
| `SLH-DSA-SHA2-128f` | 1 | 128 bit | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved | Fast signing; larger signatures (17088 B); CNSA does not include SLH-DSA. BSI requires Category 3 minimum; only 192/256 parameter sets listed |
| `SLH-DSA-SHA2-[192s\|192f]` | 3 | 192 bit | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved | CNSA does not include SLH-DSA |
| `SLH-DSA-SHA2-[256s\|256f]` | 5 | 256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved | CNSA does not include SLH-DSA |
| `SLH-DSA-SHAKE-[128s\|128f\|192s\|192f\|256s\|256f]` | 1–5 | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved | SHAKE-based variants; identical security, different internal hash; CNSA does not include SLH-DSA. BSI requires Category 3 minimum; only 192/256 parameter sets listed |

> ℹ **Stateless:** SLH-DSA is stateless (unlike LMS/XMSS); no state management required. Signing is slow but requires no storage state. Suitable where signing frequency is low and verification speed matters more than signing speed.

### 6.4 FN-DSA / Falcon digital Signatures (FIPS 206 pending)

| Pattern | NIST Level | Security | NIST | BSI | CNSA | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `FN-DSA-512` | 1 | 128 bit | ⊘ Not approved | — Not yet evaluated by BSI | ⊘ Not approved | FIPS 206 in development (no public draft published as of 2026-10; NIST has announced no publication date); compact signatures (666 B); floating-point dependency; CNSA mandates ML-DSA-87 |
| `FN-DSA-1024` | 5 | 256 bit | ⊘ Not approved | — Not yet evaluated by BSI | ⊘ Not approved | FIPS 206 in development; 1280 B signatures; CNSA does not include FN-DSA |

> ⚠ **IEEE 754 compliance (`{floatingPointMode}`):** FN-DSA/Falcon uses FFT-based Gaussian sampling that relies on IEEE 754 floating-point arithmetic. Execution with extended precision (x87), flush-to-zero, or non-standard rounding **deviates from the specification** and may weaken or break security. Require `ieee754-strict` mode or `integer-emulation` in FIPS 140-3 and CC environments. FIPS 206 is still in development: no public draft has been published and the document is absent from NIST's drafts open for comment (checked 2026-10-04).

> ℹ **FIPS 206 standardisation status:** FIPS 203, 204, and 205 were published as final standards on 13 August 2024. FIPS 206 (FN-DSA / Falcon) follows a separate timeline: the NIST PQC standardisation page lists it as "in development"; as of 2026-10-04 no initial public draft has been published and NIST has announced no publication date. Implementations may reference the Falcon Round 3.1 specification in the interim.

---

## 7. Digital Signatures (stateful)

| Pattern | Security | NIST | BSI | CNSA | Sources | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `LMS_SHA256_M32_H{5\|10\|15\|20\|25}` | 128-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208; RFC 8554; CNSA 2.0 | **Stateful** — 256-bit classical / 128-bit post-quantum; n=32; CNSA 2.0 software/firmware signing |
| `LMS_SHA256_M24_H{5\|10\|15\|20\|25}` | 96-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208; RFC 8554; CNSA 2.0 | CNSA 2.0 recommended parameter family for NSS; n=24 |
| `LMS_SHAKE_M32_H{5\|10\|15\|20\|25}` | 128-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208 | SHAKE256/256 hash variant; n=32; CNSA permits SP 800-208 LMS variants |
| `LMS_SHAKE_M24_H{5\|10\|15\|20\|25}` | 96-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208 | SHAKE256/192 hash variant; n=24 |
| `HSS-*` | 128-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208; RFC 8554; CNSA 2.0 | Multi-level LMS; product of per-level capacities; state at each level |
| `XMSS-SHA2_[10\|16\|20]_[256\|512]` | 128–256-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208; RFC 8391; CNSA 2.0 | **Stateful** — WOTS+ OTS; SHA-256 (n=32) or SHA-512 (n=64); CNSA software signing. NIST approves the SHA-256 sets only: the SHA-512 sets of RFC 8391 are not approved (SP 800-208 §5) |
| `XMSS-SHAKE_[10\|16\|20]_[256\|512]` | 128–256-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208; RFC 8391 | SHAKE-based XMSS variants. NIST approves the SHAKE256/256 sets of SP 800-208 only: the SHAKE128 and SHAKE256 sets of RFC 8391 are not approved (SP 800-208 §5) |
| `XMSS-SHA2_[10\|16\|20]_192` | 96-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208 | SHA-256/192 (n=24); SP 800-208 addition |
| `XMSS-SHAKE256_[10\|16\|20]_192` | 96-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208 | SHAKE256/192 (n=24); SP 800-208 addition |
| `XMSSMT-*` | 128–256-bit PQ | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.3) | ✅ Mandatory (Software/firmware signing) | SP 800-208; RFC 8391; CNSA 2.0 | Multi-tree XMSS; very large signing volumes; d-layer hypertree |

> ⚠ **Statefulness:** Signing the same state twice under LMS, HSS, XMSS, or XMSS^MT is cryptographically catastrophic — it directly exposes the private key. Not suitable for general-purpose signing; use for code/firmware signing where frequency is low and state is fully controlled.

> 🔒 **SP 800-208 §8.1 hardware mandate:** Private key state for LMS and XMSS **shall** be maintained within a hardware cryptographic module validated to **FIPS 140-2/3 Level 3 or higher**. The current index value (state) must be stored in nonvolatile memory **before** any signature is exported from the module. Signing outside a validated hardware module is non-compliant.

> ℹ **Signing capacity planning:** Tree height h determines the maximum number of one-time signatures per key pair (2^h). For HSS/XMSS^MT with L levels, total capacity is 2^(h₁+h₂+…+hₗ). Choose heights to outlast the expected key lifetime with margin; re-keying a root is a significant operation. SP 800-208 §6 requires use of an approved DRBG (SP 800-90A) seeded to at least 8n bits of entropy for key generation.

---

## 8. Key Derivation Functions

| Pattern | Security | NIST | BSI | Sources | Notes |
|:---|:---|:---|:---|:---|:---|
| `HKDF-[SHA-256\|SHA-384\|SHA-512]` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table B.1) | RFC 5869; SP 800-56C Rev 2; SP 800-135; BSI TR-02102-1 | Standard two-step KDF (Extract + Expand); use in TLS 1.3, HPKE, OPAQUE |
| `SP800-108-[HMAC-SHA256\|HMAC-SHA384\|HMAC-SHA512\|AES-CMAC]` | 128–256 bit | ✓ Approved | ◌ Ambiguous (TR-02102-1 v2026-01 Table B.1) | SP 800-108r1 | Counter, feedback, and double-pipeline modes; approved for FIPS 140-3 |
| `SP800-56C-*` | 128–256 bit | ✓ Approved | ✅ Recommended (TR-02102-1 Table B.1) | SP 800-56C Rev 2 | One-step and two-step KDFs for key-establishment protocols |
| `TLS13-PRF-[SHA-256\|SHA-384]` | 128–192 bit | ✅ Recommended | ✅ Recommended (derived from the cipher suites of TR-02102-2 v2026-01) | RFC 8446; SP 800-135 | TLS 1.3 HKDF-based PRF |
| `TLS12-PRF-SHA-256` | 128 bit | ✓ Approved | ✅ Recommended (derived from the cipher suites of TR-02102-2 v2026-01) | SP 800-135; RFC 5246 | TLS 1.2 only; SHA-256 minimum; acceptable in maintained TLS 1.2 deployments |
| `ANSI-KDF-[X9.42\|X9.63]-[SHA-256\|SHA-384\|SHA-512]` | 128–256 bit | ✓ Approved | — Not addressed in TR-02102-1 | SP 800-56A; SP 800-135 | Used in ECIES and CMS key agreement |
| `TLS10-PRF-*` | <112 bit | 🚫 Disallowed | ⊖ Not recommended (TR-02102-2 v2026-01 §3.2) | SP 800-131A Rev 2; RFC 8996 | TLS 1.0/1.1 PRF (MD5+SHA-1); disallowed |
| `SSL30-PRF-*` | — | 🚫 Disallowed | — | RFC 7568 | SSLv3 disallowed entirely |

---

## 9. Password-based Key Derivation and Password Hashing

| Pattern | Security | NIST | BSI | Sources | Notes |
|:---|:---|:---|:---|:---|:---|
| `Argon2id-*-[19456\|65536\|262144\|1048576]-[2\|3]-1` | 128+ bit | ⊘ Not approved | ✅ Recommended (TR-02102-1 §B.1.2) | BSI TR-02102-1 §B.1.2; OWASP 2023 | PHC winner; memory-hard; side-channel resistant variant; min m=19456 KiB, t=2, p=1 (OWASP web); m=65536 KiB for higher security |
| `scrypt-[32768\|65536\|1048576]-8-1-*` | 128+ bit | ⊘ Not approved | — Not addressed in TR-02102-1 | RFC 7914 | N=32768 minimum (OWASP); N=1048576 high-security. Not mentioned in BSI TR-02102-1; only Argon2id recommended for software-based password KDF |
| `bcrypt-[12\|13\|14]-*` | 128 bit | ⊘ Not approved | — Not addressed in TR-02102-1 | — | Cost ≥ 12 (2024 minimum); input truncated at 72 bytes. Not mentioned in BSI TR-02102-1; only Argon2id recommended for software-based password KDF |
| `PBKDF2-HMAC-[SHA-256\|SHA-384\|SHA-512]-[600000\|1000000]-*-[32\|48\|64]` | 128–256 bit | ✓ Approved | — Not addressed in TR-02102-1 | SP 800-132; OWASP 2023 | Minimum 600,000 iterations for PBKDF2-HMAC-SHA-256 (SP 800-132 2023 update); salt ≥ 128 bits. PBKDF2 not mentioned in TR-02102-1; BSI recommends Argon2id (§B.1.2) |
| `PBKDF2-HMAC-SHA-1-*` | ≤112 bit | ❌ Deprecated (deprecated through 2030, disallowed from 2031) | — Not addressed in TR-02102-1 | SP 800-132 | SHA-1 deprecation applies; use SHA-256 minimum. BSI: SHA-1 should never be used; PBKDF2 not listed in TR-02102-1 |
| `PBKDF1-*` | — | 🚫 Disallowed | — Not addressed in TR-02102-1 | RFC 8018 §6.1 | PBKDF1 disallowed; only supports short keys; superseded by PBKDF2. BSI TR-02102-1 does not mention PBKDF1 |

> ⚠ **Password hash without memory hardness:** PBKDF2 lacks memory hardness and is GPU-parallelisable. For password storage, prefer Argon2id or scrypt. PBKDF2 is acceptable for derived key material in standards-constrained environments (TLS, IKE).

> ⚠ **bcrypt 72-byte limit:** bcrypt silently truncates passwords at 72 bytes. Passwords longer than 72 bytes with identical first 72 bytes hash identically. Pre-hash with SHA-256 if longer passwords must be supported — but use a proper memory-hard function for new designs.

---

## 10. Random Number Generators and DRBGs

### 10.1 NIST SP 800-90A DRBGs

| Pattern | Security | NIST | BSI | Sources | Notes |
|:---|:---|:---|:---|:---|:---|
| `HMAC_DRBG-[SHA-256\|SHA-384\|SHA-512]` | 128–256 bit | ✓ Approved | — Not addressed in TR-02102-1; BSI uses AIS 20/31 framework | SP 800-90A Rev 1; BSI AIS 20/31 (DRG.2+) | Best-proven security (machine-verified proof); preferred DRBG for general use |
| `Hash_DRBG-[SHA-256\|SHA-384\|SHA-512]` | 128–256 bit | ✓ Approved | — Not addressed in TR-02102-1; BSI uses AIS 20/31 framework | SP 800-90A Rev 1 | Hash-only; no block cipher required; formal security proof |
| `CTR_DRBG-[AES-128\|AES-192\|AES-256]` | 128–256 bit | ✓ Approved | — Not addressed in TR-02102-1; BSI uses AIS 20/31 framework | SP 800-90A Rev 1; BSI AIS 20/31 | Fastest; used internally by Windows BCryptGenRandom and Intel RDRAND; **no formal security proof** |
| `CTR_DRBG-AES-256` | 256 bit | ✓ Approved | — Not addressed in TR-02102-1; BSI uses AIS 20/31 framework | SP 800-90A Rev 1; FIPS 140-3 | Preferred CTR_DRBG instantiation for FIPS 140-3 modules |
| `CTR_DRBG-AES-[128\|192\|256]-noDF` | 128–256 bit | ✓ Approved | — Not addressed in TR-02102-1; BSI uses AIS 20/31 framework | SP 800-90A Rev 1 §10.2.1 | Without derivation function; entropy input must equal seed length exactly; security properties degraded |
| `Hash_DRBG-[SHA-1\|SHA-224]` | 112 bit | ❌ Deprecated (deprecated through 2030, disallowed from 2031) | — Not addressed in TR-02102-1; BSI uses AIS 20/31 framework | SP 800-90A Rev 1; SP 800-131A | SHA-1 at 112-bit security; acceptable through 2030 (NIST); not recommended by BSI |
| `CTR_DRBG-3DES` | 112 bit | 🚫 Disallowed | — Not addressed in TR-02102-1; BSI uses AIS 20/31 framework | SP 800-90A Rev 1; SP 800-131A Rev 2 | 3DES deprecated 2023; do not use |
| `Dual_EC_DRBG` | — | 🚫 Disallowed | — Not addressed in TR-02102-1 | SP 800-90A Rev 1 (withdrawn 2014) | Deliberately backdoored via NSA-chosen elliptic curve points; withdrawn June 2015 |

> ⚠ **Prediction resistance:** Enable prediction resistance (`{predictionResistance}=true`) only if a live entropy source is always available. For most software deployments, use periodic reseeding instead (every 2²⁴ generate calls or per schedule). Prediction resistance adds a live entropy-source dependency that can fail in VMs and embedded systems.

> ⚠ **DRBG reseed interval:** SP 800-90A mandates reseeding after ≤ 2⁴⁸ generate calls. Implementations should use shorter intervals (e.g., 2²⁴) for defence in depth, especially in virtualised environments where VM snapshots can replay DRBG state.

> ⚠ **Personalization string:** Always supply a unique `{personalizationString}` at DRBG instantiation (e.g., application name + PID + timestamp). This provides domain separation at no security cost and prevents multiple instances seeded from the same entropy source from producing correlated output (SP 800-90A §8.7.1).

### 10.2 Accumulator-based CSPRNGs

| Pattern | Security | NIST | BSI | Sources | Notes |
|:---|:---|:---|:---|:---|:---|
| `Fortuna-AES-256-SHA-256` | 256 bit | ⊘ Not approved | — Not addressed in TR-02102-1 | BSI AIS 20/31; Ferguson-Schneier *Cryptography Engineering* | 32 entropy pools; automatic pool-based reseeding; no entropy estimator required; deployed in macOS/iOS since 2020. Fortuna not mentioned in TR-02102-1; BSI uses AIS 20/31 framework |
| `Fortuna-*` | 128–256 bit | ⊘ Not approved | — Not addressed in TR-02102-1 | BSI AIS 20/31 | Non-standard cipher/hash variants reduce assurance; prefer canonical AES-256-SHA-256 form. Fortuna not mentioned in TR-02102-1 |
| `Yarrow-*` | variable | ❌ Deprecated | — Not addressed in TR-02102-1 | — | Superseded by Fortuna; entropy estimator requirement difficult to implement correctly; do not use for new designs |

### 10.3 OS-provided Entropy APIs

| Pattern | NIST | Availability / Source | Notes |
|:---|:---|:---|:---|
| `getrandom()` | ✅ Recommended | Linux ≥ 3.17; SP 800-90B | Blocks only until initialization; same pool as /dev/urandom; preferred over /dev/urandom for new Linux code |
| `/dev/urandom` | ✓ Approved | Linux / macOS / BSD | Never blocks after boot; identical to /dev/random on Linux ≥ 5.6; backed by ChaCha20-DRNG (Linux) or Fortuna (macOS) |
| `/dev/random` | ⚠ Conditional | Linux ≤ 5.5 | **Blocking** on Linux < 5.6; identical to /dev/urandom on Linux ≥ 5.6; avoid blocking behaviour in daemons |
| `BCryptGenRandom` | ⊘ Not approved | — Not addressed in TR-02102-1 | CTR_DRBG-AES-256 internally; FIPS 140-3 validated |
| `getentropy()` | ✅ Recommended | macOS / BSDs; RFC-like | Non-blocking; limited to 256 bytes per call; preferred on macOS/BSDs |

### 10.4 Hardware RNG Interfaces

| Pattern | NIST | Availability / Source | Notes |
|:---|:---|:---|:---|
| `RDRAND` | ⊘ Not approved | — Not addressed in TR-02102-1 | CTR_DRBG on-die; **must not be the sole entropy source**; combine with OS entropy (XOR or HKDF); trust concerns about Intel microcode control |
| `RDSEED` | ⊘ Not approved | — Not addressed in TR-02102-1 | Direct conditioned hardware entropy; suitable for **seeding** DRBGs; slower than RDRAND; may return failure (CF=0) — must retry |
| `TPM_RNG-*` | ✓ Approved | TCG TPM 2.0; SP 800-90B | FIPS 140-3 validated TPMs; low throughput (10–50 KB/s); excellent trust boundary; provides independent entropy from CPU |

### 10.5 BSI AIS 20/31 Functionality Classes

| Class | Description | Minimum use case |
|:---|:---|:---|
| **DRG.2** | Software DRBG (SP 800-90A mechanisms qualify) | Key generation, nonces for standard applications |
| **DRG.3** | DRBG with prediction resistance (live entropy before each output) | High-security key generation |
| **DRG.4** | Enhanced prediction resistance | Long-term key generation in FIPS 140-3 / CC EAL 4+ modules |
| **PTG.2** | Physical TRNG (validated entropy source + conditioner) | Seeding software DRBGs in hardware modules |
| **PTG.3** | Enhanced TRNG | Smart card / HSM key generation |
| **NTG.1** | Non-deterministic RBG (TRNG + DRBG, highest assurance) | CA root key generation, HSM master keys |

### 10.6 Non-cryptographic PRNGs (always disallowed for security use)

| Pattern | NIST | Notes |
|:---|:---|:---|
| `MT19937` | 🚫 Disallowed | State fully recoverable from 624 consecutive 32-bit outputs; default `random` in Python, PHP, Ruby |
| `Xoshiro(256\|512)(+\|++\|**)` | 🚫 Disallowed | Linear feedback; fast but cryptographically insecure |
| `PCG-*` | 🚫 Disallowed | LCG + output permutation; statistically good but not crypto-safe |
| `LCG-*` | 🚫 Disallowed | Trivially predictable from one output value |

> ⚠ **Language default PRNGs:** `Math.random()` (JavaScript), `random.random()` (Python), `rand()` (C stdlib), `Random` (Java) — all use non-cryptographic PRNGs. Never use these for key generation, nonces, session tokens, CSRF tokens, or any security material. Use `crypto.getRandomValues()` (Web), `secrets` (Python), `SecureRandom` (Java), or OS-level APIs.

---

## 11. PQC Candidates and non-standardised Algorithms

> For NIST PQC transition timelines and migration guidance, see
> [cryptographic-protocol-status.md §4.7](cryptographic-protocol-status.md).
> Standardised PQC algorithms (ML-KEM, ML-DSA, SLH-DSA) are documented in their
> functional sections: §4.1 (Key Encapsulation), §6.2–§6.4 (Digital Signatures).

> **Source:** NIST IR 8545, *Status Report on the Fourth Round of the NIST Post-Quantum Cryptography Standardization Process*, March 2025 (doi:10.6028/NIST.IR.8545). Covers the Round 4 evaluation of HQC, BIKE, Classic McEliece, and SIKE. BSI verdicts per BSI TR-02102-1 v2026-01 (2026-01-23) §2.4 (§2.4.1–§2.4.4), verified 2026-07-22; BSI recommends all listed PQC KEMs only in **hybrid** combination with a classical mechanism.

#### Key Encapsulation

| Algorithm | Security | NIST | BSI TR-02102-1 | CNSA 2.0 | Key sizes | Notes |
|:---|:---|:---|:---|:---|:---|:---|
| `HQC-128` / `HQC-192` / `HQC-256` | 128 / 192 / 256 bit | ⚠ Conditional | ⏳ Pending (TR-02102-1 v2026-01 §2.4.4) | — Not in CNSA 2.0 | ek: 2241 / 4514 / 7237 B; dk: 2321 / 4602 / 7333 B (or 32 B compressed); ct: 4433 / 8978 / 14421 B; K: 32 B | **NIST selected March 2025** (Round 4) as fifth PQC standard (code-based backup KEM); FIPS draft + final expected ~2027; sizes from HQC spec v2025-08-22 |
| `FrodoKEM-640` / `976` / `1344` | 128 / 192 / 256 bit | ❌ Not standardised | ✅ 976 / 1344 (§2.4.1) | — Not in CNSA 2.0 | pk: 9616 / 15632 / 21520 B; ct: 9720 / 15744 / 21632 B | Conservative plain-LWE basis (no ring/module structure); available in liboqs / OQS-OpenSSL. **BSI TR-02102-1 §2.4.1 recommends FrodoKEM-976 and FrodoKEM-1344 for hybrid use** — the "more conservative choice" vs ML-KEM (unstructured lattice); FrodoKEM-640 is *not* BSI-recommended; ISO standardisation ongoing |
| `Classic McEliece` (all parameter sets) | 128–256 bit | ❌ Not standardised by NIST | ✅ Recommended (§2.4.2) | — Not in CNSA 2.0 | pk: 261 KB–1.36 MB; ct: 96–208 B | **Not selected Round 4 (NIST IR 8545)**: NIST skeptical of widespread adoption due to large public keys; mceliece460896/f fall short of claimed Category 3 (meet at least Category 2 per NIST); ISO/IEC 18033-2 concurrent standardisation effort ongoing — NIST may develop standard if ISO version gains wide use; ciphertext is smallest of all PQC KEMs; used in McTiny and post-quantum WireGuard. BSI recommends mceliece460896/6688128/8192128 (+f variants) |
| `BIKE-L1` / `L3` / `L5` | 128 / 192 / 256 bit | ❌ Not standardised | — Not addressed | — Not in CNSA 2.0 | pk: ~1541 / ~3083 / ~6162 B; ct: ~1573 / ~3115 / ~6194 B | **Not selected Round 4 (NIST IR 8545)**: decisive concern is immature DFR analysis — a new weak-key class (gathering property) found in Round 4 causes DFR ≥ 2⁻¹¹⁷ at Level 1, defeating IND-CCA2 security; would require ~9% block-size increase (r: 12 323 → 13 477) and post-selection tweaks; 6–10× slower key generation and 5–7× slower decapsulation than HQC; smaller keys/ciphertext than HQC (~70%/~30%); available in liboqs |
| `NTRU-HPS-2048-677` (Level 1) | 128 bit | ❌ Not standardised | — Not addressed | — Not in CNSA 2.0 | pk + ct: ~930 B | NTRU patents expired 2017; perfectly correct (no decryption failures); round 3 finalist not selected |
| `LightSaber` / `Saber` / `FireSaber` | 128 / 192 / 256 bit | ❌ Not standardised | — Not addressed | — Not in CNSA 2.0 | pk: 672 / 992 / 1312 B; ct: 736 / 1088 / 1472 B | Module-LWR (power-of-two moduli); Round 3 finalist not selected in favour of ML-KEM |

#### Broken Algorithms (do not use)

| Algorithm | Broken by | Year | Notes |
|:---|:---|:---|:---|
| `SIKE` / `SIDH` (all parameter sets) | Castryck-Decru classical polynomial-time attack | 2022 | Isogeny-based KEM; completely broken — no computationally hard problem remains |
| `Rainbow` (all levels) | Ward Beullens ("Breaking Rainbow Takes a Weekend on a Laptop") | 2022 | Multivariate OV signature — Round 3 finalist; private key recoverable efficiently |
| `GeMSS` (all levels) | Multiple cryptanalysis results (2020–2022) | 2020–2022 | Big-Field multivariate signature — security claims invalidated |

---

## 12. TLS / Protocol Quick-Reference

| Version | NIST | Sources | Notes |
|:---|:---|:---|:---|
| **TLS 1.3** | ✅ Recommended | RFC 8446; NIST SP 800-52 Rev 2 §3.1; BSI TR-02102-2 v2026-01 | ECDHE-only forward secrecy; AEAD-only cipher suites; no renegotiation. NIST `shall` support since 2024-01-01; BSI use up to 2032+. |
| **TLS 1.2** + strong ciphers | ⚠ Conditional | RFC 5246; NIST SP 800-52 Rev 2 §3.1; BSI TR-02102-2 v2026-01 §3.2 | Acceptable with ECDHE + AES-GCM + SHA-256+; disable RC4, 3DES, CBC-SHA1 cipher suites. **BSI `use up to 2031`** (no quantum-safe key agreement standardisable for TLS 1.2). |
| **TLS 1.0 / 1.1** | 🚫 Disallowed | RFC 8996; BSI TR-02102-2 v2026-01 | POODLE, BEAST, SWEET32; disallowed. NIST `may` support only when interop with non-government systems requires it (SP 800-52r2 §3.1). |
| **SSL 3.0** | 🚫 Disallowed | RFC 7568; NIST SP 800-52 Rev 2 §3.1 | POODLE; disallowed; NIST `shall not`. |
| **TLS 1.2 cipher suites with SHA-1** | 🚫 Disallowed | BSI TR-02102-2 v2026-01; RFC 9155 | e.g., TLS_RSA_WITH_AES_128_CBC_SHA; disallowed for new configurations |
| **TLS cipher suites with NULL / EXPORT** | 🚫 Disallowed | — | No encryption / deliberately weakened |

> Per-suite tables and authority comparison (IETF / IANA / NIST / BSI) live in
> [cryptographic-tls-cipher-suites.md §12 / §13 / §14](cryptographic-tls-cipher-suites.md#12-bsi-tr-02102-2-v2026-01-tls-recommendations).

---

## 13. Deprecated and disallowed consolidated Reference

| Pattern | Reason | Disallowed since | Source |
|:---|:---|:---|:---|
| `DES-*` | 56-bit key; brute-forceable | 2001 (NIST) | SP 800-131A |
| `3DES-*` | 64-bit block; birthday bound; 112-bit max | Encryption: 2024 | SP 800-131A Rev 2 §2 |
| `RC4-*` | Statistical biases; NOMORE, RC4NOMORE attacks | 2015 | RFC 7465; SP 800-131A |
| `RC2-*` | Legacy; key-size attacks | 2014 | SP 800-131A |
| `IDEA-*` | Not FIPS; patented legacy | — | BSI |
| `Blowfish-*` | 64-bit block; birthday bound | — | — |
| `AES-*-ECB` | Deterministic; pattern-revealing | Never approved | SP 800-38A |
| `MD5` | Collision attacks (2004+); preimage weakness | 2013 | SP 800-131A |
| `SHA-1` | Collision attacks (SHAttered 2017) | Signatures: 2013 | SP 800-131A Rev 2 §9 |
| `RSASSA-PKCS1-*-new-signing` | Not IND-CCA2; timing oracles | 2016 (new signing) | FIPS 186-5 |
| `RSAES-PKCS1-*` | Bleichenbacher; ROBOT attack | New use: disallowed | SP 800-131A |
| `DSA-1024-*` | 80-bit security | 2013 | SP 800-131A Rev 2 |
| `ECDSA-P-192-*` | 96-bit security | 2013 | SP 800-131A Rev 2 |
| `RSASSA-*-1024-*` | 80-bit security | 2013 | SP 800-131A Rev 2 |
| `Dual_EC_DRBG` | NSA kleptographic backdoor | 2013 (withdrawn 2015) | SP 800-90A withdrawn |
| `CTR_DRBG-3DES` | 3DES deprecated | 2023 | SP 800-131A Rev 2 |
| `CTR_DRBG-*-noDF` | Degraded security; fixed-length entropy only | — | SP 800-90A Rev 1 |
| `Hash_DRBG-SHA-1` | SHA-1 deprecation at DRBG level | Deprecated through 2030, disallowed from 2031 | SP 800-131A Rev 3 |
| `TLS 1.0 / 1.1` | BEAST, POODLE, weak PRF | 2020 (RFC 8996) | RFC 8996 |
| `MT19937` | State recoverable; not CSPRNG | Never secure | — |
| `LCG-*` | Trivially predictable | Never secure | — |
| `Rainbow-[I\|III\|V]-*` | Broken 2022 — private key recoverable in hours (Beullens) | 2022 | NIST Round 3 delisted |
| `SIKE-*` / `SIDH-*` | Broken 2022 — classical polynomial-time attack (Castryck-Decru) | 2022 | NIST Round 3 delisted |
| `GeMSS-*` | Security claims invalidated by cryptanalysis (2020–2022) | 2022 | NIST Round 3 delisted |

---

## 14. Security Strength Equivalence (SP 800-57 Part 1 Rev 5)

Key-length equivalence guidance derived from NIST SP 800-57 Part 1 Rev 5, *Recommendation for Key Management: Part 1 — General* (May 2020).

### 14.1 Comparable Security Strengths across Algorithm Families (Table 2)

All values from §5.6.1 Table 2 (pp. 54–55).

| Security strength (bits) | Symmetric cipher | FFC key size (L, N) | IFC key size (k) | ECC key size (f) | NIST |
|:---|:---|:---|:---|:---|:---|
| < 80 | 2TDEA, SKIPJACK | L=1024, N=160 | 1024 | 160–223 | 🚫 Disallowed |
| 112 | 3TDEA | L=2048, N=224 | 2048 | 224–255 | 🔜 Transitional (through 2030) |
| 128 | AES-128 | L=3072, N=256 | 3072 | 256–383 | ✅ Recommended |
| 192 | AES-192 | L=7680, N=384 | 7680 | 384–511 | ✅ Recommended |
| 256 | AES-256 | L=15360, N=512 | 15360 | 512+ | ✅ Recommended |

**Column definitions:**

- **FFC (L, N):** L = bit length of the field order *p*; N = bit length of the subgroup order *q*. Applies to DSA, DH, and MQV over finite fields.
- **IFC (k):** bit length of the RSA modulus *n = pq*. Applies to RSA encryption (RSAES-OAEP) and RSA signatures (RSASSA-PSS, RSASSA-PKCS1-v1_5).
- **ECC (f):** bit length of the elliptic-curve base-point order. Applies to ECDSA, ECDH, EdDSA, and related schemes. Ranges reflect that any curve order within the interval provides the stated security strength.

> ℹ **FFC parameters (SP 800-57 §5.6.1.1):** Use only NIST-approved or RFC 7919 named groups — custom prime generation requires full validation per SP 800-56A.

> ℹ **IFC (RSA) security strength:** A 2048-bit RSA modulus provides approximately 112 bits of security, not 128. The common assumption that "2048-bit RSA = 128-bit security" is incorrect per SP 800-57 Table 2. 3072-bit RSA is the minimum for 128-bit security.

### 14.2 Planning Horizon and Security-Strength Adequacy

SP 800-57 Rev 5 §5.6.2–§5.6.3 and SP 800-131A Rev 2:

> ⚠ **Superseded for public-key algorithms.** The tables of this section give the strength-based horizon of SP 800-57 Rev 5 and SP 800-131A Rev 2 (112 bits through 2030). The NIST transition schedule of 2026-12-30 replaces it for the quantum-vulnerable algorithms, independent of key size: ECDSA, ECDH and EdDSA on P-224, P-256 and edwards25519 are deprecated through 2027 and disallowed from 2028; RSA and finite-field Diffie-Hellman from 2048 bits, P-384, P-521 and edwards448 are acceptable through 2028, deprecated 2029 through 2032 and disallowed from 2033. For symmetric algorithms, hash functions and MACs the 2030 horizon of the 112-bit strength stands (deprecated through 2030, disallowed from 2031). Sections 4 to 6 carry the status per algorithm.

| Security strength (bits) | NIST | Planning horizon |
|:---|:---|:---|
| < 80 | 🚫 Disallowed | Disallowed since 2013. No algorithm providing only 80-bit security may be used to protect data. |
| 112 | 🔜 Transitional | Acceptable minimum through **31 December 2030**. Keys remaining in use beyond 2030 must provide at least 128-bit security. |
| 128 | ✅ Recommended | Required minimum from **1 January 2031** onward. Recommended for all new designs. |
| 192 | ✅ Recommended | Exceeds minimum requirements; appropriate for high-assurance applications. |
| 256 | ✅ Recommended | Highest tier; recommended for long-term protection and quantum-resilient symmetric designs. |

**Table 4 — Security strength time frames** (SP 800-57 Rev 5 §5.6.3):

| Security strength | Through 2030 — Applying protection | Through 2030 — Processing | 2031 and beyond — Applying protection | 2031 and beyond — Processing |
|:---|:---|:---|:---|:---|
| < 112 | 🚫 Disallowed | Legacy use | 🚫 Disallowed | Legacy use |
| 112 | Acceptable | Acceptable | 🚫 Disallowed | Legacy use |
| 128 | Acceptable | Acceptable | Acceptable | Acceptable |
| 192 | Acceptable | Acceptable | Acceptable | Acceptable |
| 256 | Acceptable | Acceptable | Acceptable | Acceptable |

- **Applying protection:** Using an algorithm/key to encrypt, sign, or generate a MAC.
- **Processing:** Decrypting, verifying a signature, or verifying a MAC on data that was previously protected.
- **Legacy use:** The algorithm/key may be used only to process already-protected data, not to protect new data.

### 14.3 Approved Algorithms per Security-Strength Tier

Based on SP 800-57 Rev 5 §5.6.1 and the referenced FIPS standards.

| Security strength (bits) | Symmetric encryption | Hash (collision resistance) | Digital signatures | Key agreement | KEM (post-quantum) |
|:---|:---|:---|:---|:---|:---|
| < 80 | 2TDEA (🚫) | SHA-1 (🚫 for signatures) | DSA-1024, RSA-1024, ECDSA-P-192 (all 🚫) | DH-1024, ECDH-P-192 (all 🚫) | — |
| 112 | 3TDEA (🔜 deprecated 2024) | SHA-224 | RSA-2048 (PSS/PKCS1), DSA-2048 (🔜), ECDSA-P-224 | DH-2048, ECDH-P-224 | — |
| 128 | AES-128 | SHA-256, SHA3-256 | RSA-3072+, ECDSA-P-256+, EdDSA-Ed25519, ML-DSA-44 | ECDH-P-256, X25519, FFDH-3072+, ML-KEM-512 | ML-KEM-512 |
| 192 | AES-192 | SHA-384, SHA3-384 | RSA-7680, ECDSA-P-384, ML-DSA-65 | ECDH-P-384, FFDH-7680, ML-KEM-768 | ML-KEM-768 |
| 256 | AES-256 | SHA-512, SHA3-512 | RSA-15360, ECDSA-P-521, EdDSA-Ed448, ML-DSA-87 | ECDH-P-521, X448, FFDH-15360, ML-KEM-1024 | ML-KEM-1024 |

> ℹ **PQC note:** ML-KEM (FIPS 203) and ML-DSA (FIPS 204) were standardised in August 2024, after SP 800-57 Rev 5 was published. They are included here at the NIST security levels stated in their respective FIPS publications. SP 800-57 Rev 6 (Initial Public Draft December 2025) is expected to incorporate PQC algorithm mappings formally.

### 14.4 Hash Function Security Strength (SP 800-57 Rev 5 §5.6.1)

Hash functions provide two distinct security properties with different bit strengths:

| Hash function | Output (bits) | Collision resistance (bits) | Preimage resistance (bits) |
|:---|:---|:---|:---|
| SHA-1 | 160 | < 80 (broken) | 160 |
| SHA-224 | 224 | 112 | 224 |
| SHA-256 | 256 | 128 | 256 |
| SHA-384 | 384 | 192 | 384 |
| SHA-512 | 512 | 256 | 512 |
| SHA3-256 | 256 | 128 | 256 |
| SHA3-384 | 384 | 192 | 384 |
| SHA3-512 | 512 | 256 | 512 |

> For digital signatures and certificates, the collision-resistance strength of the hash must meet or exceed the security strength of the signing key. For HMAC, preimage resistance applies — HMAC-SHA-1 can still provide 112-bit security (deprecated through 2030 and disallowed from 2031 per NIST; not recommended by BSI).

### 14.5 Quantum Impact on Security-Strength Equivalence

The equivalence table in §14.1 assumes classical (non-quantum) adversaries. Grover's algorithm halves the effective security of symmetric ciphers and hash preimage resistance; Shor's algorithm breaks RSA, DH, DSA, and ECC entirely in polynomial time.

| Algorithm family | Classical security | Quantum security | Mitigation |
|:---|:---|:---|:---|
| AES-128 | 128 bit | ~64 bit (Grover) | Use AES-256 for quantum resilience |
| AES-256 | 256 bit | ~128 bit (Grover) | Sufficient post-quantum |
| RSA, DH, DSA (all sizes) | 80–256 bit | 0 (Shor) | Migrate to ML-KEM / ML-DSA |
| ECDSA, ECDH (all curves) | 128–256 bit | 0 (Shor) | Migrate to ML-KEM / ML-DSA |
| ML-KEM-768 | — | ~192 bit (NIST Level 3) | NIST-standardised PQC |
| ML-DSA-65 | — | ~192 bit (NIST Level 3) | NIST-standardised PQC |

> ⚠ **Harvest-now-decrypt-later:** Data encrypted today with RSA or ECDH may be stored by adversaries and decrypted once a cryptographically relevant quantum computer is available. SP 800-57 Rev 5 does not yet address quantum threat timelines; the NIST transition schedule of 2026-12-30 sets the dates (see the note in section 14.2), and NIST's PQC programme (FIPS 203/204/205) provides the migration path.

### 14.6 Cryptoperiod Recommendations (SP 800-57 Rev 5 §5.3)

A *cryptoperiod* is the time span during which a specific key is authorised for use. SP 800-57 Part 1 §5.3, Table 1:

| Key type | Originator-usage period | Recipient-usage period |
|:---|:---|:---|
| Private signature key | 1–3 years | — |
| Public signature-verification key | Several years (depends on key size and security strength) | |
| Symmetric authentication key | ≤ 2 years | ≤ OUP + 3 years |
| Private authentication key | 1–2 years | |
| Symmetric data-encryption key | ≤ 2 years | ≤ OUP + 3 years |
| Symmetric key-wrapping key | ≤ 2 years | ≤ OUP + 3 years |
| Symmetric RBG key | Per SP 800-90 | — |
| Symmetric master / key-derivation key | ~1 year | — |
| Private key-transport key | ≤ 2 years | |
| Symmetric key-agreement key | 1–2 years | |
| Private static key-agreement key | 1–2 years | |
| Private ephemeral key-agreement key | One transaction | |

Key rules:
- A single key **shall** be used for only one purpose (§5.2).
- Private signature keys **shall** be destroyed at the end of their cryptoperiod.
- Ephemeral private keys **shall** be destroyed immediately after use.
- Key update (deriving a new key from the current key to replace it) is **disallowed** for federal applications.

### 14.7 FIPS 140 Validation Requirements (SP 800-57 Part 2 Rev 1)

SP 800-57 Part 2 Rev 1 (May 2019) establishes key management policy requirements for federal agencies. All cryptographic functions **shall** be performed using FIPS 140-validated cryptographic modules.

| FIPS 199 impact level | Required FIPS 140 level | Notes |
|:---|:---|:---|
| Low | Level 1+ | |
| Moderate | Level 3+ | Cryptographic module must provide physical tamper evidence/response |
| High | Level 3+ | |

Application-specific requirements (SP 800-57 Part 3 Rev 1):

| System role | FIPS 140 level | Source |
|:---|:---|:---|
| Certificate Authority (CA), Key Recovery Server | Level 3+ | Part 3 §2 |
| Registration Authority (RA) | Level 2+ | Part 3 §2 |
| OCSP Responder | Level 3+ | Part 3 §2 |
| End-user / relying party | Level 1+ | Part 3 §2 |

### 14.8 Key Protection Requirements (SP 800-57 Rev 5 §6)

| Key/information type | Confidentiality | Integrity | Backup | Archive |
|:---|:---|:---|:---|:---|
| Private signature key | Required | Required | No | No |
| Private key-agreement key | Required | Required | Yes | Yes |
| Symmetric encryption key | Required | Required | Yes | Yes |
| Symmetric authentication key | Required | Required | Yes | No |
| Public key (any) | — | Required | Yes | Yes |
| Shared secret | Required | Required | No | No |
| RBG seed | Required | Required | No | No |
| Ephemeral private key | Required | Required | No | No |

---

For protocol-specific deployment guidance (SSH, IPsec/IKEv2, CNSA 2.0, quantum threat context, PKI, S/MIME, Kerberos, DNSSEC, SPDM), see [cryptographic-protocol-status.md](cryptographic-protocol-status.md).

---

*§14–§21 were moved to cryptographic-protocol-status.md on 2026-04-06. Consult current NIST SP 800-131A, BSI TR-02102, and NSA CNSA advisory editions for horizon dates and any post-publication amendments.*
