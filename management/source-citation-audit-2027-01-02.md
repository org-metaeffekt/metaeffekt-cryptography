# Source Citation Audit (2027-01-02)

> Audit of the source citations in the catalogue documents and in the registry
> (`ae-pattern-validator/.../registry/cr-*.yaml`) against the cited texts. Trigger: the citation of NIST IR 8214C for
> Triple DES, a document that does not say what it was cited for. Every statement below was read from the cited
> text; nothing is taken from memory. Scratch tooling and extracted texts: `.scratch/citation-audit/`.

## 1. Scope and Method

| Step | Tool | Result |
|:---|:---|:---|
| Inventory of citations (designation plus section, table, appendix) | `extract_citations.py` | 617 distinct citations, 366 designations, about 1,200 mentions with a locator |
| Does the cited section or table exist? | `verify_locators.py` | 197 locators checked against 22 texts on disk |
| Does the section name the object? | reading; `blocks_by_source.py` | BSI TR-02102-1 (all cited sections), NIST passages |
| Tables against registry blocks | `check_bsi_tls.py`, `check_sp80052.py` | TR-02102-2 Tables 3 to 13; SP 800-52 Rev 2 §3.3.1 |
| Row subject against cited document | `cooccurrence.py` | 303 row citations, candidates read by hand |
| RFC requirement levels | three fetches of the public RFC texts | 112 IETF blocks against 19 RFCs |

Texts on disk: the PDFs in `.downloads/` (BSI TR-02102-1 and -2, CNSA 2.0 advisory, TCG Algorithm Registry Rev 1.35
and Version 2.0, SP 800-131A Rev 2, SP 800-186, SP 800-208, SP 800-227, SP 800-52 Rev 2, SP 800-56A Rev 3,
SP 800-57 Parts 1 to 3, FIPS 140-3 IG, IR 8547, IR 8545, DSP0274) and four RFC texts.

## 2. Verified without Finding

- **TR-02102-2 (TLS).** All 88 table rows match the registry: every TLS entry with BSI `recommended` is in the
  cited table with the cited `useUpTo` year, and no TLS entry is `recommended` outside the tables.
- **SP 800-52 Rev 2.** 60 cipher suite citations; each suite is listed in the cited subsection.
- **TCG.** All 20 blocks match the classification of the Algorithm Registry (17 TCG Standard, 3 TCG Legacy).
- **NIST blocks with a source.** SP 800-131A Rev 2 Table 2 (`len(n) < 224` disallowed), SP 800-186 Appendix H.1
  and H.2 with FIPS 140-3 IG C.A, SP 800-186 §3.2.2, SP 800-57 Part 3 Rev 1 §8 (GSS-TSIG).
- **RFC 8221, RFC 8247, RFC 9142, RFC 4344, RFC 6649, RFC 8429, RFC 8758, RFC 8624 (signing column).** The terms
  of the blocks equal the keywords of the RFCs.
- **TR-02102-1**, where the section or table names the object: Tables 2.1, 2.7, 3.1, 3.2, 4.1, 5.1, 5.7 and B.1
  (HKDF, SP 800-56C), §2.3.2 to §2.3.4, §2.4.1 to §2.4.3 for the listed parameter sets, §5.3.1 to §5.3.4.3, §B.1.2.

## 3. Corrected: Locators

Citations that named a section or table that does not exist or holds something else. The correct locator was read
from the text. No posture changed.

| Where | Was | Is | Reason |
|:---|:---|:---|:---|
| Algorithm status, source column, ECDH rows (4) | TR-02102-1 §3.5 | §2.3.6 | Numbering of an older edition; §3 is symmetric encryption |
| Algorithm status, source column, ECDSA rows (4) | TR-02102-1 §3.4 | §5.3.3 | as above |
| Algorithm status, ECIES row | TR-02102-1 §3.6; SP 800-56A | §2.3.4 | SP 800-56A does not specify ECIES |
| Algorithm status, RSASSA-PSS row | TR-02102-1 §3.6 | §5.3.1 | |
| Algorithm status, Argon2id row | TR-02102-1 §3.9 | §B.1.2 | |
| Algorithms and glossary, SRTP | TR-02102-1 §3.6 | Appendix C.1 | |
| Parameters, GCM / CCM tag and IV heading | TR-02102-1 §3.4 | §3.1.2 | Conditions of use |
| Protocol status, PKI authorities | TR-02102-1 §3.5/§3.6 | §5.3 | Signature algorithms, also for certificates |
| Algorithm status, Montgomery and Edwards curves | SP 800-186 §2.3, §2.4 | §3.2.2, §3.2.3 | |
| Algorithm status, binary curves | SP 800-186 Appendix G | §3.3 | Appendix G is implementation aspects |
| Hardware requirement for LMS and XMSS keys (4 places) | SP 800-208 §5.3 | §8.1 | §5.3 is XMSS with SHAKE256/256 |
| Approved random bit generator | SP 800-208 §3.4 | §6 | §3.4 is prefixes and bitmasks |
| Parameters, LMS / LM-OTS / HSS / XMSS headings | SP 800-208 §4 Table 1; §3 Table 2; §6; §7; §8 | §4 Tables 2, 4, 6, 8; §4 Tables 1, 3, 5, 7; §4; §5; §5 | Table 1 is LM-OTS, Table 2 LMS; §7 and §8 are multi-tree and conformance |
| `cr-dnssec.yaml`, TSIG HMAC blocks (6) | TR-02102-1 §5.5 | §5.2 | §5.5 does not exist; MACs are §5.2 |
| `cr-ipsec.yaml`, IKEv2 integrity (2) | RFC 8247 §2.2 | §2.3 | §2.2 is the PRF |
| `cr-ipsec.yaml`, AES-CTR (3) | RFC 8221 §5 | §8 | Not in the table; §8: "defaults to MAY" |
| `cr-ssh.yaml`, `rsa-sha2-*` (2), `ssh-rsa` | RFC 8332 §3.3 | §3; §5.2 | §3.3 is algorithm discovery |

## 4. For Decision: Statements the Source does not support

Each item would change a `term`, a `status` or a document statement, so nothing was changed.

### 4.1 BSI: Mechanisms that TR-02102-1 does not name

TR-02102-1 (2026-01) contains no mention of NIST P-curves, Curve25519, Curve448, EdDSA, SHA-224, Triple DES, RC4,
MD5, ChaCha20, PBKDF2 or a 2000-bit transition. Its elliptic curve parameters are the Brainpool curves (Table B.3).

| Blocks | Recorded | What the text says | Proposal |
|:---|:---|:---|:---|
| `spdm:ML-KEM-512`, `spdm:ML-DSA-44`, `spdm:SLH-DSA-*-128s/f` (6) | `recommended` | Only categories 3 and 5 are recommended (Tables 2.7, 5.6, 5.7) | Align with the core entries (`ML-KEM` 512) |
| `ECDH` curves `Curve25519`, `X25519`, `Curve448`, `X448`; `dnssec:ED25519`, `dnssec:ED448` (§5.4.4 does not exist) | `recommended` / `approved` | Not mentioned | Note "not addressed", no status |
| `P-256`, `P-384`, `P-521` under `ECDH`, `ECDSA`, `ECIES`; `spdm:secp*`, `spdm:ECDSA_ECC_NIST_*` | `recommended`, Part 1 | Part 1 names Brainpool only; TR-02102-2 Tables 6 and 10 recommend secp256r1/384r1/521r1 for TLS | Cite Part 2, or a condition "q of at least 250 bits" |
| `spdm:ffdhe2048`; `krb:pkinit-dh-2048`, `krb:pkinit-rsa-2048` (`transitional`, 2030) | `approved` / `transitional` | Key length at least 3000 bits; no transition period | Not recommended by key length |
| `FFDH`, `spdm:ffdhe3072/4096`, `krb:pkinit-dh-3072`, DNSSEC RSA | `approved` | "recommended" from 3000 bits (§2.3.5, Remark 2.12) | `recommended` with the term |
| `kdfs/SP800-108` | `recommended`, Table B.1 | Table B.1 lists the two-step KDF of SP 800-56C and HKDF; SP 800-108 is cited for key update (§3.3) | Cite §3.3 |
| Kerberos encryption types (6), source §3.3 | `approved` / `recommended` | §3.3 is key wrapping; Kerberos is not addressed | Registry reading, no term |
| `HQC` row of the algorithm status document | "Recommended (§2.4.4)" | BSI "intends to include HQC" after the standard is published | "Pending", as the registry says |

### 4.2 BSI: "Not listed" recorded as a Verdict

The introduction says that mechanisms not listed are not necessarily considered insecure.

- `not recommended` with the term `not-recommended` (assigned on 2027-01-01): `FrodoKEM` 640 and `ClassicMcEliece`
  348864(f), 6960119(f). The text does not say so; they are absent from Tables 2.5 and 2.6. The term was my
  assignment and is wrong on these five blocks.
- `disallowed`: `ML-KEM` 512, `ML-DSA` 44, `SHA` 224 and 512/224, `AES` modes OFB, CFB and ECB: absent from the
  tables, no statement.
- `disallowed` citing §1.5: `RSAES-PKCS1`, `RSASSA-PKCS1`, `spdm:RSASSA_*`. §1.5: "it is not recommended to use
  this format in new systems". This is the one place where BSI says "not recommended".
- `disallowed` with a source that is a phrase ("SHA-1 disallowed", "MD5 broken", "RC4 broken", "3DES disallowed",
  "DSA disallowed"; 12 blocks): only SHA-1 is addressed (Remark 4.2: "should therefore never be used as a secure
  cryptographic hash function"); DSA is recommended until 2029 (§5.3.2).

Proposal: three cases. Stated by BSI ("not recommended": PKCS #1 v1.5) gets the term. Absent from a list gets a note
and no status. A registry judgment keeps its status without term and without a section citation.

### 4.3 BSI: Periods of Use that have ended

TR-02102-2 gives "use up to" 2026 for Table 4 and the `TLS_RSA_PSK_*` suites (20 entries) and 2025 for
`rsa_pkcs1_*` (3 entries). These 23 blocks read `recommended` after the year has passed. The status is correct as a
quotation; whether a passed year changes the status is a modelling question (NIST blocks use `phases` for this).

### 4.4 IETF: Terms that differ from the cited RFC

| Blocks | Recorded | RFC text | 
|:---|:---|:---|
| `3des-cbc`, `hmac-sha1` (RFC 4253) | `may` | REQUIRED (§6.3, §6.4) |
| `hmac-sha1-96` (RFC 4253) | `may` | RECOMMENDED |
| `ssh-dss` (RFC 4253) | `should-not` | REQUIRED (§6.6); no RFC read deprecates it |
| `ssh-rsa` (RFC 8332) | `should-not` | §5.2: implementations "SHOULD start to disable" it by default; no keyword on the algorithm |
| `rsa-sha2-512` (RFC 8332), `hmac-sha2-512` (RFC 6668) | `should` | OPTIONAL |
| `ssh-ed25519`, `ssh-ed448` (RFC 8709) | `may` | SHOULD implement (§3) |
| `ecdsa-sha2-nistp*` (RFC 5656) | `may` | MUST for an SSH ECC implementation (§10.1) |
| Kerberos `aes*-cts-hmac-sha2*` (RFC 8009, 4), `aes*-cts-hmac-sha1-96` (RFC 3962, 3), AES-GCM for SSH (RFC 5647, 2) | `should` / `may` | No requirement level stated |
| `krb:pkinit-dh-2048` (RFC 4556) | `may` | MUST support group 14 (§3.2.1) |
| `krb:pkinit-rsa-2048` (RFC 4556) | `may` | RECOMMENDED, at least 2048 bits (§3.2.3.2) |
| TSIG `hmac-sha1` (RFC 8945 §6) | `must` | Implementation MUST, **use NOT RECOMMENDED** |
| TSIG `hmac-md5` | `may` | Implementation MAY, **use MUST NOT** |
| TSIG `hmac-sha256` | `must` | Implementation MUST, use RECOMMENDED |

RFC 8945 and RFC 8624 give two columns (implement and use; signing and validation). The registry records one. For
TSIG this reads HMAC-SHA-1 as `mandatory` and HMAC-MD5 as `conditional`, which misleads. Proposal: record the use
column as the posture and the implementation column as a second field; the same for DNSSEC validation.

### 4.5 Superseded Sources

- **RFC 8624** is obsoleted by **RFC 9904** (November 2025). The recommendations now live in the IANA registry
  "DNS Security Algorithm Numbers" with four columns; RFC 9904 states that it does not change them. 11 blocks and the
  DNSSEC section cite RFC 8624.
- **RFC 8221 and RFC 8247** are updated by **RFC 9395** (April 2023); no level of a recorded algorithm changes.
- **TCG Algorithm Registry.** `.downloads/` holds Version 2.0 (2025-07-28), which is newer than Rev 1.35; 19 of 20
  blocks and the vocabulary cite Rev 1.35. Version 2.0 keeps the classification of the 20 objects and adds
  identifiers for ML-KEM, ML-DSA and SLH-DSA.
- **IANA.** The 104 blocks with the term `D` cite "RFC 8447 (IANA Recommended column)"; `D` was introduced by
  RFC 9847.

### 4.6 Document Statements

- Algorithm status, `CAMELLIA`, `ChaCha20-Poly1305` and `Poly1305` rows: "recommended via TR-02102-2 for TLS".
  TR-02102-2 (2026-01) names neither Camellia nor ChaCha20. The catalogue source cells for `camellia` and
  `chacha20-poly1305` cite TR-02102-1, which names neither.
- Algorithm status, HQC row: "SP 800-227 (draft Jan 2025)"; SP 800-227 is final and does not mention HQC.

### 4.7 Decisions

**2027-01-02, section 4.1 (applied).** Silence, absence from a list and announced intent become visible as a status
instead of a verdict or a missing block. Three statuses without a verdict and one basis were added:

| Kind | Value | Meaning |
|:---|:---|:---|
| status | `not addressed` | The authority's documents do not mention the object; written only where a block exists |
| status | `ambiguous` | The authority treats the mechanism and its list should state this variant, but does not |
| status | `pending` | The authority has announced that it intends to include the object |
| basis | `derived` | The registry infers the status from the authority's statements on the components (`note` required) |

They carry no `term`, rank between the positive statuses and the objections where a row combines an entry with a
parameter value, count as no data in the divergence report, and are reported by the validator at INFO level
(`UNASSESSED_VALUE`). Defined in `scripts/validate_consistency.py`, `SecurityStatus.java`, the registry README and
the status legend.

| Group | Blocks | Was | Is |
|:---|:---|:---|:---|
| a | `spdm:ML-KEM-512`, `spdm:ML-DSA-44`, `spdm:SLH-DSA-*-128s/f` (6) | `recommended` | `ambiguous`, scope, Tables 2.7, 5.7, 5.6 |
| b | `SP800-108` | `recommended`, Table B.1 | `ambiguous`, scope, Table B.1 |
| c | `FFDH` | `approved` | `recommended` with term, condition "length of p at least 3000 bits" |
| c | `spdm:ffdhe3072`, `spdm:ffdhe4096`, `krb:pkinit-dh-3072` | `approved` | `recommended` with term, rule, §2.3.5 and Remark 2.12 |
| d | `spdm:ffdhe2048`, `krb:pkinit-dh-2048`, `krb:pkinit-rsa-2048` | `approved`; `transitional` 2030 | `not recommended`, rule |
| d | `FFDH` groups below 3000 bits (8 values, new blocks) | entry status | `not recommended`, rule |
| e | `P-256`, `P-384`, `P-521` under `ECDH` and `ECDSA`; `spdm:secp*r1`, `spdm:ECDSA_ECC_NIST_*` (12) | `recommended`, Part 1 | `recommended`, TR-02102-2 Tables 6 and 10, or 11 and 12, condition "stated for TLS" |
| e | `P-256`, `P-384`, `P-521` under `ECIES` | `recommended` | `ambiguous`, scope, Table B.3 |
| f | `Curve25519`, `X25519`, `Curve448`, `X448` under `ECDH`; `dnssec:ED25519`, `dnssec:ED448` | `recommended`; `approved` | `not addressed` |
| g | `krb:aes*-cts-hmac-sha2*` (2), `krb:hmac-sha256-128`, `krb:hmac-sha384-192` | `recommended`, §3.3 | `recommended`, derived, Tables 3.1, 3.2, 4.1, 5.1 |
| g | `krb:aes*-cts-hmac-sha1-96` (2) | `approved`, §3.3 | `not recommended`, derived, Remark 4.2 |

Four results differ from the proposal, each because of the text:

- **`SP800-108`.** §3.3 and §B.1.1 reference SP 800-108 for an input encoding and for key control security; neither
  recommends it as a mechanism. Table B.1 lists the two-step key derivation of SP 800-56C and HKDF.
- **ECIES with NIST curves.** The TLS tables of Part 2 cover key agreement and signatures, not ECIES.
- **Kerberos with HMAC-SHA-1.** Remark 4.2: the use of SHA-1 "as part of an HMAC construction ... should also be
  avoided".
- **DNSSEC RSA** (`dnssec:RSASHA256`, `dnssec:RSASHA512`) stays `approved`: the algorithms use PKCS #1 v1.5
  signatures, which belongs to section 4.2.

The status was first named `not listed` and renamed `ambiguous` on the same day: absence from a list is either
a verdict the authority states (`non-approved`), ambiguous, or the mechanism is not treated at all
(`not addressed`), so a separate `not listed` has no case of its own.

Every changed block keeps the recorded posture under `previous` with `recordedUntil: 2027-01-02`. Open: about 225
BSI blocks hold only a note ("Not addressed in TR-02102-1") and no status; the HQC block holds "Pending" as a note.

**2027-01-02, section 4.2 (applied).** Blocks citing TR-02102-3 and TR-02102-4 were not touched (texts not on
disk).

| Blocks | Was | Is |
|:---|:---|:---|
| `ML-KEM` 512, `ML-DSA` 44, `ML-DSA` deterministic | `disallowed` | `ambiguous`, Tables 2.7 and 5.7 |
| `SHA` 224 and 512-224 | `disallowed` | `ambiguous`, Table 4.1 |
| `AES` OFB, CFB128 | `disallowed` | `ambiguous`, Table 3.2 |
| `AES` ECB | `disallowed` | `not recommended`, §3.1.1 (the text describes the weakness of ECB) |
| `FrodoKEM` 640; `ClassicMcEliece` 348864(f), 6960119(f) | `not recommended` with term | `ambiguous`, Tables 2.5 and 2.6, term removed |
| `RSAES-PKCS1`, `RSASSA-PKCS1`, `spdm:RSASSA_*` (3), `dnssec:RSASHA256`, `dnssec:RSASHA512`, `dnssec:RSAMD5` | `disallowed`; `approved` | `not recommended` with term `not-recommended`, §1.5 |
| `spdm:RSAPSS_2048` | `disallowed` | `not recommended`, rule, §5.3.1 |
| `dnssec:RSASHA1`, `dnssec:RSASHA1-NSEC3-SHA1`, `dnssec:DSA`, `dnssec:DSA-NSEC3-SHA1` | `disallowed`, phrase | `disallowed`, Remark 4.2 |
| `dnssec-tsig:hmac-sha1`, `krb:hmac-sha1`, `krb:des3-cbc-sha1-kd` | `conditional`; `disallowed` | `not recommended`, Remark 4.2 (Kerberos: derived) |
| `dnssec-tsig:hmac-sha224`, `dnssec-tsig:hmac-md5` | `approved`; `disallowed` | `ambiguous`, §5.2 with Table 4.1 |
| `krb:rc4-hmac`, `krb:rc4-hmac-exp` | `disallowed` | `not recommended`, rule, §3.2 (no dedicated stream ciphers are recommended) |
| `krb:des-cbc-md5`, `dnssec-tsig:gss-tsig`, `SIKE`, `Rainbow`, `GeMSS` | `disallowed`; `approved`; `broken` | `not addressed` |
| `TLS10-PRF` | `disallowed` | `not recommended` with term, TR-02102-2 §3.2 |
| 223 blocks that held only a note ("Not addressed in TR-02102-1" and variants) | no status | `not addressed`, note kept |
| `HQC` | no status | `pending`, §2.4.4 |

Differences from the proposal, each because of the text: the DNSSEC DSA algorithms sign with SHA-1 and stay
`disallowed` (DSA itself is recommended until 2029, §5.3.2); ECB and RC4 fall under statements the text does make;
HMAC with MD5 or SHA-224 is a variant of a mechanism BSI covers, hence `ambiguous`.

**Open: 12 note-only blocks whose subject the text does name.** They were left unchanged because "not addressed"
is wrong for them: `MLS` and `SRTP` (Appendix C gives recommendations), `CatKDF` (recommended, §2.2), `dev-random`,
`dev-urandom` and `BCryptGenRandom` (§8, Remarks 8.1 and 8.2), `KAS2` (Appendix A), `f8` (Appendix C.1),
`SPHINCS+` (Remark 5.11), `CBC-MAC` (as part of CCM), `SHAKE256` (in the SLH-DSA parameter sets), `McEliece`
(as Classic McEliece).

**2027-01-02, section 4.4 (applied, except the two-column RFCs).** The term is the keyword of the RFC; the status
follows the `ietf` vocabulary (`must` → `mandatory`, `should` → `approved`, `may` → `conditional`).

| Blocks | Was | Is |
|:---|:---|:---|
| `3des-cbc`, `hmac-sha1`, `ssh-dss` (RFC 4253 §6.3, §6.4, §6.6) | `may`; `should-not` | `must`, `mandatory` |
| `hmac-sha1-96` (RFC 4253 §6.4) | `may` | `should` |
| `ssh-rsa` (RFC 8332 §5.2) | `should-not` | `deprecated`, no term |
| `rsa-sha2-512` (RFC 8332 §3), `hmac-sha2-512` (RFC 6668 §2) | `should` | `may` |
| `ssh-ed25519`, `ssh-ed448` (RFC 8709 §3) | `may` | `should` |
| `ecdsa-sha2-nistp256/384/521` (RFC 5656 §10.1) | `may` | `must`, condition "for implementations of RFC 5656" |
| `aes128/256-gcm@openssh.com` (RFC 5647); `krb:aes*-cts-hmac-sha1-96`, `krb:hmac-sha1` (RFC 3962); `krb:aes*-cts-hmac-sha2*`, `krb:hmac-sha256-128`, `krb:hmac-sha384-192` (RFC 8009) | `may`; `should` | `ambiguous`, no term: the RFC states no requirement level |
| `krb:pkinit-dh-2048` (RFC 4556 §3.2.1) | `may` | `must` |
| `krb:pkinit-rsa-2048` (RFC 4556 §3.2.3.2) | `may` | `should` |

`3des-cbc`, `hmac-sha1` and `ssh-dss` now read IETF `mandatory` against NIST and BSI `disallowed`. That is the
state of the RFCs: no RFC that was read withdraws the requirement of RFC 4253. An IETF block without term shows its
status in the protocol tables.

**2027-01-02, two-column sources and RFC 9904 (applied; sections 4.4 and 4.5).** A block may carry
`implementation` (`term`, `status`, `note`, `processing`): the requirement to implement, where the source states
it apart from the requirement to use. The block's own posture is the use.

- **TSIG (RFC 8945 §6, Table 3, fetched 2027-01-02).** Seven blocks: the Use column is the posture, the
  Implementation column is `implementation`. `hmac-sha1` is now `should-not` (implementation `must`), `hmac-md5`
  `must-not` (implementation `may`), `hmac-sha256` `should` (implementation `must`); `hmac-sha224`, `hmac-sha384`,
  `hmac-sha512` and `gss-tsig` are `may` in both columns.
- **DNSSEC (IANA "DNS Security Algorithm Numbers", last updated 2026-12-03, fetched 2027-01-02).** Eleven blocks
  carry the four columns: use for signing (posture), use for validation (`processing`), implement for signing
  (`implementation`) and implement for validation (its `processing`). The registry is no longer equal to RFC 8624:
  `RSASHA1` and `RSASHA1-NSEC3-SHA1` are MUST NOT for signing (RFC 9905; recorded `should-not`), `RSASHA256` and
  `ECDSAP256SHA256` are RECOMMENDED for use and MUST for implementation (recorded `must`).
- Not in the registry of this repository: algorithms 12 (ECC-GOST, MUST NOT), 17 (SM2SM3) and 23 (ECC-GOST12).

**2027-01-02, sections 4.3 and 4.5 (applied).**

- **BSI end years.** A BSI recommendation with a fixed end year is `transitional` while the year lies ahead and
  `not recommended` from 1 January after it. 72 blocks carry the two dated `phases`; the block repeats the phase in
  force today. New vocabulary term `recommended-until` (→ `transitional`); the second phase has no term and
  `basis: rule`. Result on 2027-01-02: 23 blocks with 2025 or 2026 read `not recommended` (the year stays in
  `useUpTo`), 49 blocks with 2029, 2031 or 2035 read `transitional`. "2032+" is open-ended and stays `recommended`
  (15 blocks). The three blocks citing TR-02102-3 and TR-02102-4 that already read `transitional` (2030) are
  unchanged.
- **TCG.** The 19 blocks and the source register cite TCG Algorithm Registry Version 2.0 (2025-07-28).
- **IANA.** The 104 blocks with the term `D` cite RFC 9847.

**2027-01-02, BSI blocks on key lengths and curves (applied).** 68 new BSI blocks on parameter values of
`RSAES-OAEP`, `RSAES-PKCS1`, `RSASSA-PSS`, `RSASSA-PKCS1`, `DSA`, `DLIES`, `ECDH`, `ECDSA` and `ECIES`, plus one on
the curve entry `secp256k1`:

| Values | Status | Basis |
|:---|:---|:---|
| RSA and DSA 1024 and 2048, DLIES 2048 | `not recommended` | rule: n or p of at least 3000 bits (§2.3.2, §2.3.3, §5.3.1, §5.3.2) |
| Curves below 250 bits (P-192, P-224, K-233, B-233, Brainpool 160, 192, 224) | `not recommended` | rule: q of at least 250 bits (§2.3.4, §2.3.6, §5.3.3) |
| `brainpoolP320r1` | `recommended` | Table B.3 |
| K and B curves from 283 bits, Brainpool twisted curves from 256 bits, `secp256k1` | `ambiguous` | Table B.3 lists four Brainpool curves only |

**2027-01-02, section 4.2 remainder and section 4.8 (applied).** The note-only blocks whose subject the text names:

| Entry | Status | Source |
|:---|:---|:---|
| `KAS2` | `recommended`, bilateral confirmation | Table A.2 |
| `MLS` | `recommended`, three cipher suites | Appendix C.2 Table C.1 |
| `SRTP`, `f8` | `recommended` with conditions | Appendix C.1 |
| `CatKDF` | `recommended`, with KMAC or HKDF | §2.2 Table 2.1 |
| `dev-random` | `recommended` for seed generation | §8.5.1 Table 8.1 |
| `dev-urandom` | `not recommended` (rule) | §8.5.1 Remark 8.2 |
| `BCryptGenRandom` | `conditional`: combined with another entropy source | §8.5.2, Remark 8.3 |
| `SPHINCS+` | `ambiguous` | Remark 5.11 |
| `ChaCha20` | `not recommended` (rule) | §3.2 |
| `McEliece`, `SHAKE256`, `CBC-MAC`, `Camellia` | `not addressed`; the note says where the name occurs | |

The former notes are kept under `previous`. Document statements corrected: Camellia, ChaCha20-Poly1305 and Poly1305
rows no longer claim a recommendation by TR-02102-2, the catalogue source cells of `camellia` and
`chacha20-poly1305` no longer cite TR-02102-1, and the HQC row no longer cites SP 800-227.

**2027-01-02, TR-02102-3 and TR-02102-4 available (applied).** Neither part names ChaCha20.
`ipsec-esp:chacha20-poly1305` and `chacha20-poly1305@openssh.com` read `not recommended` (rule, TR-02102-1 §3.2).
`IKEv2-PRF` is `recommended` (TR-02102-3 §3.2.2 Table 4, 2032+); `TLS12-PRF`, `TLS13-HKDF` and `SSH-KDF` are
`recommended` with basis `derived`.

**2027-01-02, the other blocks citing TR-02102-3 and TR-02102-4 (applied).** 73 BSI blocks in `cr-ipsec.yaml`
and `cr-ssh.yaml` had been written without the text: sections that do not exist (TR-02102-4 §4.1, §5.1, §6.1;
TR-02102-3 §3.4 is the SA lifetime), statuses BSI does not state (`approved`, `conditional`, `deprecated`,
`disallowed`) and recommendations the tables do not contain. All were rewritten from TR-02102-3 Tables 3 to 10 and
TR-02102-4 Tables 2 to 5; the former blocks are kept under `previous`.

| Group | Status |
|:---|:---|
| IKE groups 15, 16, 19, 20, 21, 28, 29, 30; SSH `ecdh-sha2-nistp*`, `diffie-hellman-group15-sha512`, `-group16-sha512`, `-group-exchange-sha256` | `transitional` until 2031 |
| `pgp-sign-dss` | `transitional` until 2029 |
| ESP AES-GCM, AES-CCM, AES-128/256-CBC and -CTR; HMAC-SHA-2, AES-XCBC-96, AES-CMAC-96; SSH `aes*-ctr`, `hmac-sha2-256/512`, `ecdsa-sha2-nistp*`, `x509v3-ecdsa-sha2-nistp*` | `recommended`, 2032+ |
| IKE groups 1, 2, 5, 14, 22 to 26; SSH `diffie-hellman-group14-sha256`, the SHA-1 key exchanges, `ssh-rsa`, `ssh-dss`, `hmac-sha1*`, `arcfour*` | `not recommended` by a rule of TR-02102-1 |
| `rsa-sha2-256`, `rsa-sha2-512` | `not recommended` (TR-02102-1 §1.5) |
| IKE groups 17, 18, 31, 32; `ipsec-esp:aes-192-ctr`; SSH `curve25519-sha256*`, `diffie-hellman-group17-sha512`, `-group18-sha512`, `ssh-ed25519`, `ssh-ed448`, `aes*-gcm@openssh.com`, `hmac-sha2-*-etm@openssh.com`, `aes256-cbc`; HMAC-MD5 | `ambiguous` |
| 3DES, DES, `umac-128-etm@openssh.com` | `not addressed` |

Eight entries were added for identifiers the tables list: `ipsec-dh:group28`, `group29`, `group30`,
`ipsec-esp:aes-256-ccm`, `pgp-sign-dss` and `x509v3-ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`. Their NIST
blocks are derived from the components. The IKE encryption and integrity transforms (Tables 3 and 5) have no
entries of their own: the `ipsec-esp:` and `ipsec-auth:` entries cover both planes and cite both tables.

**2027-01-02, TLS pass against TR-02102-2 (applied).** All 80 BSI blocks of `cr-tls.yaml` were compared with
Tables 3 to 5, 6, 10 to 13 by script (`tls_verify.py` in the scratch tools): identifiers, end years and statuses
agree, no identifier of the tables lacks an entry. Changes:

- The six blocks citing Tables 6 and 10 outside `cr-tls.yaml` (`ECDH` values P-256, P-384, P-521 and
  `spdm:secp256r1`, `secp384r1`, `secp521r1`) read `recommended` without the end year of both tables; they are
  `transitional` until 2031 now.
- §3.3.1.3 states that cipher suites of the type `TLS_PSK_*` are not recommended: the 15 entries carry
  `not recommended` with the term `not-recommended`.
- §3.4.2 announces `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`: both groups are `pending`.

**2027-01-02, TLS identifiers the tables do not list (applied).** The 100 remaining identifiers (84 cipher
suites, 9 groups, 7 signature schemes) carry a BSI block; every entry of `cr-tls.yaml` has one now.

| Group | Count | Status | Basis |
|:---|:---|:---|:---|
| Cipher suites with a SHA-1 MAC | 51 | `not recommended` (rule) | TR-02102-1 Remark 4.2 |
| `tls-sig:rsa_pkcs1_sha1`, `ecdsa_sha1` | 2 | `not recommended` (rule) | TR-02102-1 Remark 4.2 |
| `TLS_RSA_WITH_*` (RSA key transport), including `TLS_RSA_WITH_NULL_MD5` | 10 | `not recommended` | TR-02102-1 §1.5 |
| ChaCha20-Poly1305 cipher suites | 7 | `not recommended` (rule) | TR-02102-1 §3.2 |
| `tls-group:ffdhe2048` | 1 | `not recommended` (rule) | TR-02102-2 Table 14 |
| `CCM_8`, `DH_anon` and NULL cipher suites with SHA-2 | 16 | `ambiguous` | Tables 3 to 5 and 13 |
| `x25519`, `x448`, `ffdhe6144`, `ffdhe8192`, `X25519MLKEM768`, `MLKEM512`, `MLKEM768`, `MLKEM1024` | 8 | `ambiguous` | Tables 6 and 10 |
| `ed25519`, `ed448`, `mldsa44`, `mldsa65`, `mldsa87` | 5 | `ambiguous` | Tables 11 and 12 |

**2027-01-02, locator check (applied).** `scripts/check_locators.py` looks up every section, table, appendix and
remark cited in a registry `source:` in the text of the cited document and is part of `scripts/check.sh`. The texts
live in `.scratch/source-texts/` (`--extract` for the documents in `.downloads/`, `--fetch-rfcs` for the cited
RFCs). State: 118 distinct locators in 37 texts, none missing, no cited source without a text. Blocks under
`previous` are not checked; the check found the invented sections of TR-02102-4 there. Not covered: locators in
the Markdown documents, and whether a section says what the block claims.

**2027-01-02, IETF blocks for IPsec and the new entries (applied).** RFC 8221 and RFC 8247 were read. The 34
IETF blocks of `cr-ipsec.yaml` that carried a term agree with the tables of RFC 8221 §5, §6 and RFC 8247 §2.1,
§2.3, §2.4. Changes:

- Both RFCs state that a registered algorithm they do not mention MAY be implemented (RFC 8221 §1.2, RFC 8247
  §1.3). The DH groups 15 to 18, 20, 21, 25, 26 and 28 to 32, `hmac-sha2-384-192`, `aes-cmac-96` and, for IKEv2,
  the AES-CTR transforms carry `may` with that source (21 blocks).
- `ipsec-esp:aes-128-ccm`: SHOULD holds for `ENCR_AES_CCM_8` with 128-bit keys for IoT (condition added).
  `ipsec-esp:aes-256-ccm`: `ambiguous` for ESP (level of 256-bit keys not stated), `may` for IKEv2 (§2.1).
- IKEv2 blocks added where RFC 8247 lists the transform: `des-cbc` MUST NOT, `hmac-sha1-96` MUST-,
  `aes-xcbc-96` SHOULD (IoT), `hmac-md5-96` MUST NOT.
- SSH: `pgp-sign-dss` is OPTIONAL in RFC 4253 §6.6 (confirmed). `x509v3-ecdsa-sha2-*` are `ambiguous` (RFC 6187
  states no requirement level). The five OpenSSH-only identifiers are `not addressed`.

**Open.** Statements of TR-02102-2 without a registry object: the TLS
versions (Table 2), the PSK modes `psk_ke` and `psk_dhe_ke` (Table 9), 0-RTT data, `truncated_hmac`, the
Heartbeat, Encrypt-then-MAC and Extended Master Secret extensions, and the TLS 1.2 signature and hash
identifiers of Tables 7 and 8. The IKEv2 authentication methods of TR-02102-3 Table 7 (ECDSA, RSASSA-PSS,
ECGDSA) have no entry type in `cr-ipsec.yaml`.

**Improvement candidates.** The statuses without a verdict are listed per authority in
`cryptographic-authority-inconsistencies.md`, section "Improvement Candidates per Authority" (generated).

## 5. Not Verified

| Source | Citations | Reason |
|:---|:---|:---|
| TR-02102-3 (IPsec), TR-02102-4 (SSH) | 47 BSI blocks, 54 mentions | Not in `.downloads/` |
| FIPS 203, 204, 205, 186-5; SP 800-38 series, SP 800-56C, SP 800-90A, SP 800-108, SP 800-132 | 40 located citations | Not in `.downloads/` |
| RFC 8017, 8018, 8032, 8554, 5639 and others cited with a section | 30 located citations | Not read |
| Citations without a locator | about 5,000 mentions | Only the row subject was tested against the documents on disk (section 1) |
| CNSA blocks | 365 | No block carries a `source`; the 16 blocks with a term were read against the advisory on 2027-01-01 |

## 6. Follow-up

1. Decide section 4 (postures and terms), then apply with `previous` records where a status changes.
2. Download TR-02102-3 and TR-02102-4 (2026-01) and the FIPS and SP texts of section 5; repeat sections 1 to 3.
3. A check for `scripts/validate_consistency.py`: a cited locator must exist in the extracted text of a source that
   is registered with a local text. This would have caught all of section 3.
