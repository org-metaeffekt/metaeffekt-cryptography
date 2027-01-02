# Cryptographic Authority Inconsistencies

Cross-authority comparison of cryptographic algorithm guidance from **IETF**, **NIST**,
**BSI**, **NSA CNSA 2.0**, and **CA/Browser Forum**. This document records concrete
cases where the authorities disagree on an algorithm's status, highlights substantive
policy disagreements, and explains the recurring patterns behind them.

The findings are generated automatically by `scripts/validate_consistency.py`
(check #9 — *NIST/BSI authority divergence*) which scans both
[`cryptographic-algorithm-status.md`](cryptographic-algorithm-status.md) and
[`cryptographic-protocol-status.md`](cryptographic-protocol-status.md), normalises
each cell to a 6-tier severity scale, and reports any row where authorities differ.

> **Generated content:** the statistics and all divergence tables below are generated from the two status
> documents by `scripts/generate_status_tables_from_yaml.py`; `scripts/check.sh` fails when they are stale. The
> pattern descriptions, actions and reconciliation guidance are hand-written.

> **Note on continuous revision:** Authorities update their guidance on different
> cycles (NIST SP 800-131A revisions, BSI annual TR-02102-1 updates, NSA CNSA
> milestones). The list below should be re-validated against the latest published
> versions before relying on it for compliance decisions.

---

## Comparing Authorities

| Authority | Scope | Document |
|:---|:---|:---|
| **IETF** | Protocol-level — RFCs that mandate algorithms within a given protocol | RFC 9142 (SSH), RFC 8221/8247 (IPsec), RFC 8624 (DNSSEC), RFC 8945 (TSIG), RFC 8429 (Kerberos), … |
| **IANA** | Protocol-level — registry of negotiable protocol Parameters | TLS cipher suites, supported groups, signature schemes; IPsec transforms; SSH algorithms |
| **NIST** | US civilian / federal — algorithm-level | SP 800-131A Rev 2, SP 800-57, FIPS 197/180-4/186-5/202/203/204/205 |
| **BSI** | German / EU civilian — algorithm-level + protocol-level | TR-02102-1 v2026-01 (algorithms), TR-02102-3 (IPsec), TR-02102-4 (SSH) |
| **CNSA** | US military / National Security Systems — algorithm-level | NSA CNSA 2.0 Cybersecurity Advisory PP-22-1338 (Sep 2022) |
| **CABF** | Public-trust PKI — used only in PKI tables | CA/Browser Forum Baseline Requirements §6.1.5 |

> **IANA vs IETF:** IANA maintains the registries; IETF writes the RFCs that
> define algorithms and set the requirement levels (MUST/SHOULD/MAY). An IANA
> "Recommended=Y" entry reflects the IETF's assessment at the time the algorithm
> was registered. IANA recommendation status is about *interoperability* —
> whether implementations should support the algorithm for protocol compliance —
> not about *cryptographic security*. An algorithm can be IANA-recommended but
> NIST-disallowed (e.g., HMAC-SHA1-96 in IPsec: IANA Recommended=MUST-,
> NIST disallowed due to SHA-1).
>
> **Why no IETF/IANA column at the algorithm level?** IETF and IANA operate at
> the protocol level — they define which algorithms a protocol implementation
> must support, not which algorithms are cryptographically secure. Their guidance
> lives in [`cryptographic-protocol-status.md`](cryptographic-protocol-status.md)
> and in the YAML composite registries (`cr-tls.yaml`, `cr-ssh.yaml`,
> `cr-ipsec.yaml`). For the full TLS cipher suite decomposition with IANA
> recommendation status, see
> [`cryptographic-tls-cipher-suites.md`](cryptographic-tls-cipher-suites.md).

---

## Methodology

### Severity Tiers

Every status cell is normalised to one of six tiers, lowest = most permissive. The leading symbol of the cell
decides; the vocabulary columns show how the authorities' own terms map onto the tiers:

| Tier | Symbol | Status | NIST | BSI | CNSA | IANA | IETF |
|:---:|:---|:---|:---|:---|:---|:---|:---|
| 0 | ✅ | Mandatory / Recommended | Preferred acceptable | Empfohlen | Required | Recommended=Y | MUST |
| 1 | ✓ | Approved | Acceptable | — | — | — | SHOULD |
| 2 | ⚠ / ◯ | Conditional | Acceptable (restricted) | — | — | — | MAY, MUST- |
| 3 | 🔜 | Transitional | Deprecated (with date) | Until \<year\> | Transitional | — | — |
| 4 | ❌ / ⊘ | Deprecated / Not approved | Deprecated; not in the status catalogue | Legacy | Not in CNSA 2.0 | Recommended=N, Recommended=D | SHOULD NOT |
| 5 | 🚫 | Disallowed / Broken | Disallowed | Not recommended | Disallowed | — | MUST NOT |

Cells without a posture (`—`) are not compared. `⊘ Not approved` means that the authority does not list the
algorithm among its approved ones (NIST: not in the status catalogue; CNSA: not in CNSA 2.0, for the functions the
suite names algorithms for). It is a posture of tier 4: weaker than an explicit disallowance, but the algorithm
cannot be used where the authority's approval is required.

### Divergence Classification

For each row, the maximum tier difference among the present authorities is computed:

| Class | Tier difference | Interpretation |
|:---|:---:|:---|
| **MAJOR** | ≥ 3 | Substantive policy disagreement; one authority recommends or permits while another disallows |
| **MEDIUM** | 2 | Notable nuance; e.g., one says Recommended, another says Conditional |
| **minor** | 1 | Wording difference (Approved vs Recommended) without practical impact |

### Normalisation Rules

The following textual cues take precedence over the leading status symbol:

- `until` → tier 3 (e.g., BSI's "✅ Until 2031" is treated as transitional, not Recommended)
- `conditional` → tier 2 (even if cell starts with ✓ or ✅)
- `transitional` → tier 3

This avoids misclassifying time-bounded approvals as full Recommendations.

The parser also handles **escaped pipes** (`\|`) inside markdown cells so that
patterns like `AES-[128\|192\|256]-GCM` are correctly recognised as a single column
rather than being split into multiple columns.

---

## Summary

The figures below are generated from the two status documents by
`scripts/generate_status_tables_from_yaml.py` (same computation as check 9 of
`scripts/validate_consistency.py`).

<!-- AUTOGEN:BEGIN authority-divergence-summary -->
Total comparable rows across both files: **219**

| Category | Count | Share |
|:---|---:|---:|
| All authorities agree | 27 | 12 % |
| Diverging guidance | 192 | 88 % |
| ↳ MAJOR (tier diff ≥ 3) | 55 | 25 % |
| ↳ MEDIUM (tier diff = 2) | 34 | 16 % |
| ↳ minor (tier diff = 1) | 103 | 47 % |
<!-- AUTOGEN:END authority-divergence-summary -->

A large share of the MAJOR rows is **driven by CNSA 2.0's restrictive scope** (pattern A below) —
CNSA mandates only AES-256, SHA-384, ML-KEM-1024, ML-DSA-87, and the SP 800-208
stateful HBS algorithms. Anything outside this list is not approved for US National
Security Systems, even though NIST and BSI may approve it.

---

## MAJOR Divergence Patterns

Every MAJOR row is assigned to exactly one pattern by the authority that stands apart: the single strictest
authority (A, B, E) or the single most permissive one (C, D). The patterns are tested in this order, so a
row where NIST is strictest and BSI alone is most permissive is listed under D. The tables list all rows; the Notes column of the row in
the source document explains the individual case.

<!-- AUTOGEN:BEGIN authority-divergence-patterns -->
| Pattern | Direction | MAJOR Rows | Reconciliation |
|:---|:---|:---:|:---|
| **A: CNSA stricter than the other Authorities** | CNSA stricter | 19 | Use the CNSA suite for NSS; NIST/BSI for civilian systems |
| **B: BSI stricter than the other Authorities** | BSI stricter | 10 | Follow BSI where TR-02102 compliance is required |
| **C: IETF retains for Protocol Interoperability** | IETF more permissive | 14 | NIST/BSI override in regulated environments |
| **D: BSI more permissive than the other Authorities** | BSI more permissive | 6 | Plan on the stricter posture; verify against the BSI text |
| **E: NIST stricter than the other Authorities** | NIST stricter | 2 | Plan on the NIST schedule where FIPS validation or US federal use applies |
| **Other MAJOR Divergences** | mixed | 4 | Review case by case |
<!-- AUTOGEN:END authority-divergence-patterns -->

### Pattern A: CNSA stricter than the other Authorities

CNSA 2.0 is intentionally a *restrictive subset* of NIST-approved algorithms: AES-256 only, SHA-384 (SHA-512
acceptable), P-384 and RSA ≥ 3072 bit only during the transition, ML-KEM-1024 and ML-DSA-87 as the only
post-quantum parameter sets. Algorithms that NIST and BSI approve but CNSA excludes or limits:

> The NIST column follows the transition schedule of 2026-12-30. For RSA, P-384 and P-521 NIST now ends new
> protection in 2033, which is earlier than some transition years recorded for CNSA 2.0 ("Until 2035"). The
> CNSA cells state the CNSA 2.0 text as published; the earlier NIST date governs where both apply.

<!-- AUTOGEN:BEGIN authority-divergence-major-a -->
| Source | Pattern | NIST | BSI | CNSA |
|:---|:---|:---|:---|:---|
| Algorithm status §1.1 | `AES-[128\|192]-*` | ✓ Approved | ✅ Recommended (TR-02102-1 Table 3.1) | 🚫 Disallowed |
| Algorithm status §2 | `SHA-256` | ✓ Approved (FIPS 180-4) | ✅ Recommended (TR-02102-1 Table 4.1) | 🚫 Disallowed |
| Algorithm status §2 | `SHA-512/256` | ✓ Approved (FIPS 180-4) | ✅ Recommended (TR-02102-1 Table 4.1) | 🚫 Disallowed |
| Algorithm status §2 | `SHA3-[256\|384\|512]` | ✓ Approved | ✅ Recommended (TR-02102-1 Table 4.1) | ⊘ Not approved |
| Algorithm status §2 | `SHAKE128` | ✓ Approved | — | ⊘ Not approved |
| Algorithm status §2 | `SHAKE256` | ✓ Approved | — | ⊘ Not approved |
| Algorithm status §4.1 | `ML-KEM-512` | ✓ Approved (FIPS 203) | — | 🚫 Disallowed |
| Algorithm status §4.1 | `ML-KEM-768` | ✓ Approved (FIPS 203) | ✅ Recommended (TR-02102-1 Table 2.7) | 🚫 Disallowed |
| Algorithm status §5 | `ECDH-P-521` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.6) | 🚫 Disallowed (CNSA 2.0 permits ECDH only with P-384) |
| Algorithm status §5 | `FFDH-[ffdhe3072\|ffdhe4096\|ffdhe6144\|ffdhe8192]` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.5) | ⊘ Not approved |
| Algorithm status §6.1 | `ECDSA-P-521-[SHA-256\|SHA-384\|SHA-512]` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2035 (TR-02102-1 §5.3.3) | 🚫 Disallowed (CNSA 2.0 permits ECDSA only with P-384) |
| Algorithm status §6.1 | `EdDSA-Ed448` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | — | ⊘ Not approved |
| Algorithm status §6.2 | `ML-DSA-44` | ✓ Approved (FIPS 204) | — | 🚫 Disallowed |
| Algorithm status §6.2 | `ML-DSA-65` | ✓ Approved (FIPS 204) | ✅ Recommended (TR-02102-1 Table 5.7) | 🚫 Disallowed |
| Algorithm status §6.3 | `SLH-DSA-SHA2-128s` | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved |
| Algorithm status §6.3 | `SLH-DSA-SHA2-128f` | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved |
| Algorithm status §6.3 | `SLH-DSA-SHA2-[192s\|192f]` | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved |
| Algorithm status §6.3 | `SLH-DSA-SHA2-[256s\|256f]` | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved |
| Algorithm status §6.3 | `SLH-DSA-SHAKE-[128s\|128f\|192s\|192f\|256s\|256f]` | ✓ Approved | ✅ Recommended (TR-02102-1 §5.3.4.1) | ⊘ Not approved |
<!-- AUTOGEN:END authority-divergence-major-a -->

**Action:** For US National Security Systems (NSS), only the CNSA 2.0 algorithm
suite is permitted. For civilian systems, NIST and BSI guidance is sufficient.

### Pattern B: BSI stricter than the other Authorities

BSI is the strictest authority where TR-02102-1 demands a higher security margin (for example NIST Category 3 as
the minimum for post-quantum parameter sets, i.e. ML-KEM-768 / ML-KEM-1024) or does not list a mechanism that NIST
still approves:

<!-- AUTOGEN:BEGIN authority-divergence-major-b -->
| Source | Pattern | IETF | NIST | BSI | CNSA |
|:---|:---|:---|:---|:---|:---|
| Algorithm status §4 | `RSAES-OAEP-2048-*` | — | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §2.3.2: n of at least 3000 bits) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) |
| Algorithm status §6.1 | `RSASSA-PSS-2048-[SHA-256\|SHA-384\|SHA-512]-*` | — | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §5.3.1: n of at least 3000 bits) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) |
| Protocol status §1.1 | `diffie-hellman-group14-sha256` | ✅ MUST (RFC 9142 §3.2.2) | ✓ Approved | ⊖ Not recommended | — |
| Protocol status §1.2 | `rsa-sha2-256` | ✓ SHOULD (RFC 8332 §3) | ✓ Approved | ⊖ Not recommended | — |
| Protocol status §1.2 | `rsa-sha2-512` | ◯ MAY (RFC 8332 §3) | ✓ Approved | ⊖ Not recommended | — |
| Protocol status §1.3 | `chacha20-poly1305@openssh.com` | — | non-approved | ⊖ Not recommended | — |
| Protocol status §2.1 | `ipsec-dh:group14` | ✅ MUST (RFC 8247 §2.4) | ✓ Approved | ⊖ Not recommended | — |
| Protocol status §2.2 | `ipsec-esp:chacha20-poly1305` | — | non-approved | ⊖ Not recommended | — |
| Protocol status §7 | Key exchange (PKINIT) | ✅ MUST (RFC 4556 §3.2.1) | ✓ Approved | ⊖ Not recommended | — |
| Protocol status §8.1 | `dnssec:RSASHA256` | Use: signing ✓ SHOULD, validation ✓ SHOULD<br>Implement: signing ✅ MUST, validation ✅ MUST (IANA DNS Security Algorithm Numbers (2026-12-03); RFC 9904) | ✓ Approved | ⊖ Not recommended | — |
<!-- AUTOGEN:END authority-divergence-major-b -->

**Action:** Where TR-02102 compliance is required, use the mechanisms and parameter sets BSI recommends.

### Pattern C: IETF retains for Protocol Interoperability

IETF protocol RFCs prioritise interoperability with installed bases, often
retaining algorithms that NIST and BSI disallow:

<!-- AUTOGEN:BEGIN authority-divergence-major-c -->
| Source | Pattern | IETF | NIST | BSI |
|:---|:---|:---|:---|:---|
| Protocol status §1.1 | `ecdh-sha2-nistp256` | ✓ SHOULD (RFC 9142 §3.1.3) | ❌ Deprecated | 🔜 Transitional |
| Protocol status §1.1 | `diffie-hellman-group14-sha1` | ◯ MAY (RFC 9142 §3.4) | 🚫 Disallowed | ⊖ Not recommended |
| Protocol status §1.2 | `ssh-ed25519` | ✓ SHOULD (RFC 8709 §3) | ❌ Deprecated | — |
| Protocol status §1.2 | `ssh-dss` | ✅ MUST (RFC 4253 §6.6) | 🚫 Disallowed | ⊖ Not recommended |
| Protocol status §1.2 | `pgp-sign-dss` | ◯ MAY (RFC 4253 §6.6) | 🚫 Disallowed | 🔜 Transitional |
| Protocol status §1.3 | `3des-cbc` | ✅ MUST (RFC 4253 §6.3) | 🚫 Disallowed | — |
| Protocol status §1.4 | `hmac-sha1` | ✅ MUST (RFC 4253 §6.4) | ❌ Deprecated | ⊖ Not recommended |
| Protocol status §1.4 | `hmac-sha1-96` | ✓ SHOULD (RFC 4253 §6.4) | ❌ Deprecated | ⊖ Not recommended |
| Protocol status §1.4 | `hmac-md5` | ◯ MAY (RFC 4253) | 💥 Broken | — |
| Protocol status §1.4 | `hmac-md5-96` | ◯ MAY (RFC 4253) | 💥 Broken | — |
| Protocol status §2.1 | `ipsec-dh:group19` | ✓ SHOULD (RFC 8247 §2.4) | ❌ Deprecated | 🔜 Transitional |
| Protocol status §2.1 | `ipsec-dh:group25` | ◯ MAY (RFC 8247 §1.3) | 🚫 Disallowed | ⊖ Not recommended |
| Protocol status §7 | Key exchange (PKINIT) | ✓ SHOULD (RFC 4556 §3.2.3.2) | 🚫 Disallowed | ⊖ Not recommended |
| Protocol status §8.1 | `dnssec:ED25519` | Use: signing ✓ SHOULD, validation ✓ SHOULD<br>Implement: signing ✓ SHOULD, validation ✓ SHOULD (IANA DNS Security Algorithm Numbers (2026-12-03); RFC 9904) | ❌ Deprecated | — |
<!-- AUTOGEN:END authority-divergence-major-c -->

**Action:** Where the underlying primitive is broken or weak, prefer IETF's
stricter modern alternatives (e.g., SHA-256 over SHA-1, AES over 3DES) and treat
the IETF backward-compat retention as advisory only. NIST/BSI cryptographic policy
overrides IETF interop requirements in regulated environments.

### Pattern D: BSI more permissive than the other Authorities

Rows where BSI is the single most permissive authority. Three causes recur. The NIST transition schedule of
2026-12-30 deprecates ECDSA and ECDH on P-256 and EdDSA on edwards25519 (disallowed from 2028) and SHA-1 and
SHA-224 based mechanisms (disallowed from 2031), which TR-02102 v2026-01 still approves or recommends; BSI
has not yet reacted to that schedule. BSI TR-02102-1 sets explicit calendar
deadlines (typically 2029–2031) for algorithms NIST has already disallowed; there the disagreement is about
migration timing. Other rows are **listing-coverage anomalies** — a BSI table lists a mechanism at the algorithm
level although it is meant for specific use cases, or the BSI posture is recorded for the family and not for the
individual variant. They warrant cross-checking against the actual BSI text.

<!-- AUTOGEN:BEGIN authority-divergence-major-d -->
| Source | Pattern | IETF | NIST | BSI | CNSA |
|:---|:---|:---|:---|:---|:---|
| Algorithm status §1.2 | `AES-[128\|192\|256]-GCM-SIV` | — | ⊘ Not approved | ✅ Recommended (TR-02102-1 Table 3.2) | ✓ Approved (AES-256 only) |
| Algorithm status §3 | `HMAC-SHA-1` | — | ❌ Deprecated (deprecated through 2030, disallowed from 2031) | ✅ Recommended (TR-02102-1 Table 5.1) | ✓ Approved (HMAC-SHA-384/512 only) |
| Algorithm status §3 | `HMAC-MD5` | — | 🚫 Broken | ✅ Recommended (TR-02102-1 Table 5.1) | ✓ Approved (HMAC-SHA-384/512 only) |
| Algorithm status §9 | `Argon2id-*-[19456\|65536\|262144\|1048576]-[2\|3]-1` | — | ⊘ Not approved | ✅ Recommended (TR-02102-1 §B.1.2) | — |
| Protocol status §1.2 | `x509v3-ecdsa-sha2-nistp256` | — | ❌ Deprecated | ✅ Recommended (use up to 2032+) | — |
| Protocol status §8.1 | `dnssec:ECDSAP256SHA256` | Use: signing ✓ SHOULD, validation ✓ SHOULD<br>Implement: signing ✅ MUST, validation ✅ MUST (IANA DNS Security Algorithm Numbers (2026-12-03); RFC 9904) | ❌ Deprecated | ✅ Recommended | — |
<!-- AUTOGEN:END authority-divergence-major-d -->

**Action:** Plan migration on the **earlier** deadline (usually NIST's) for safety margin, and verify apparent BSI
approvals of weak variants against TR-02102-1 before relying on them.

### Pattern E: NIST stricter than the other Authorities

Rows where NIST is the single strictest authority and no single authority is the most permissive one. The pattern
exists since the NIST transition schedule of 2026-12-30: it deprecates ECDSA and ECDH on P-256 (disallowed from
2028), which the IETF requirement levels and BSI TR-02102 still recommend or require. Further rows of the same
cause are listed under pattern D, where BSI alone is the most permissive authority.

<!-- AUTOGEN:BEGIN authority-divergence-major-e -->
| Source | Pattern | IETF | NIST | BSI | CNSA |
|:---|:---|:---|:---|:---|:---|
| Algorithm status §1.2 | `AES-[128\|192\|256]-ECB` | — | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §3.1.1) | ✓ Approved (AES-256 only) |
| Protocol status §1.2 | `ecdsa-sha2-nistp256` | ✅ MUST (RFC 5656 §10.1) | ❌ Deprecated | ✅ Recommended (use up to 2032+) | — |
<!-- AUTOGEN:END authority-divergence-major-e -->

**Action:** Where FIPS validation or US federal use applies, plan on the NIST schedule; protocol profiles need a
replacement for the P-256 mechanisms (P-384, or ML-KEM and ML-DSA) before 2028, even where the RFC still says
MUST or SHOULD.

### Other MAJOR Divergences

Rows without a single authority standing apart:

<!-- AUTOGEN:BEGIN authority-divergence-major-other -->
| Source | Pattern | IETF | NIST | BSI | CNSA |
|:---|:---|:---|:---|:---|:---|
| Algorithm status §5 | `FFDH-ffdhe2048` | — | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §2.3.5) | ⊘ Not approved |
| Algorithm status §6.1 | `RSASSA-PKCS1-[3072\|4096]-[SHA-256\|SHA-384\|SHA-512]` | — | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §1.5) | ⊘ Not approved |
| Algorithm status §6.1 | `RSASSA-PKCS1-2048-*` | — | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | ⊖ Not recommended (TR-02102-1 v2026-01 §1.5) | ⊘ Not approved |
| Protocol status §8.1 | `dnssec:RSASHA512` | Use: signing ❌ SHOULD NOT, validation ✓ SHOULD<br>Implement: signing ❌ SHOULD NOT, validation ✅ MUST (IANA DNS Security Algorithm Numbers (2026-12-03); RFC 9904) | ✓ Approved | ⊖ Not recommended | — |
<!-- AUTOGEN:END authority-divergence-major-other -->

---

## MEDIUM Divergences

Notable nuances; two tiers of separation indicate a meaningful caveat that should
be flagged in security reviews.

### Algorithm-Level

<!-- AUTOGEN:BEGIN authority-divergence-medium-algo -->
| Source | Pattern | NIST | BSI | CNSA |
|:---|:---|:---|:---|:---|
| Algorithm status §4 | `RSAES-OAEP-[3072\|4096]-SHA-384-MGF1` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.2) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) |
| Algorithm status §4 | `RSAES-OAEP-[3072\|4096]-[SHA-256\|SHA-512]-MGF1` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.2) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) |
| Algorithm status §5 | `ECDH-P-384` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2031 (TR-02102-1 §2.3.6) | 🔜 Until 2030 (P-384 only; transitional) |
| Algorithm status §5 | `ECDH-P-256` | ❌ Deprecated (deprecated through 2027, disallowed from 2028) | 🔜 Until 2031 (TR-02102-1 §2.3.6) | 🚫 Disallowed (CNSA 2.0 permits ECDH only with P-384) |
| Algorithm status §5 | `ECDH-[brainpoolP256r1\|brainpoolP384r1\|brainpoolP512r1]` | ⚠ Conditional (SP 800-186 App. H.1; IG C.A) | 🔜 Until 2031 (TR-02102-1 §2.3.6) | ⊘ Not approved |
| Algorithm status §6.1 | `ECDSA-P-384-SHA-384` | ✓ Approved | 🔜 Until 2035 (TR-02102-1 §5.3.3) | 🔜 Until 2035 (P-384 + SHA-384 only; transitional) |
| Algorithm status §6.1 | `ECDSA-P-256-[SHA-256\|SHA-384\|SHA-512]` | ❌ Deprecated (deprecated through 2027, disallowed from 2028) | 🔜 Until 2035 (TR-02102-1 §5.3.3) | 🚫 Disallowed (CNSA 2.0 permits ECDSA only with P-384) |
| Algorithm status §6.1 | `ECDSA-P-384-[SHA-256\|SHA-512]` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2035 (TR-02102-1 §5.3.3) | 🔜 Until 2035 (P-384 + SHA-384 only; transitional) |
| Algorithm status §6.1 | `ECDSA-[brainpoolP256r1\|brainpoolP384r1\|brainpoolP512r1]-*` | ⚠ Conditional (SP 800-186 App. H.1; IG C.A) | 🔜 Until 2035 (TR-02102-1 §5.3.3) | ⊘ Not approved |
| Algorithm status §6.1 | `RSASSA-PSS-[3072\|4096\|7680\|15360]-SHA-384-*` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2035 (TR-02102-1 §5.3.1) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) |
| Algorithm status §6.1 | `RSASSA-PSS-[3072\|4096\|7680\|15360]-[SHA-256\|SHA-512]-*` | ✓ Approved (acceptable through 2028, deprecated 2029 through 2032, disallowed from 2033) | 🔜 Until 2035 (TR-02102-1 §5.3.1) | 🔜 Until 2035 (RSA >=3072 + SHA-384; transitional) |
| Algorithm status §6.1 | `DSA-[2048\|3072]-[SHA-256\|SHA-384\|SHA-512]` | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §5.3.2: p of at least 3000 bits; DSA-3072 recommended until 2029) | ⊘ Not approved |
| Algorithm status §6.1 | `DSA-1024-*` | 🚫 Disallowed | ⊖ Not recommended (TR-02102-1 v2026-01 §5.3.2: p of at least 3000 bits; DSA-3072 recommended until 2029) | ⊘ Not approved |
<!-- AUTOGEN:END authority-divergence-medium-algo -->

### Protocol-Level

<!-- AUTOGEN:BEGIN authority-divergence-medium-proto -->
| Source | Pattern | IETF | NIST | BSI | CABF |
|:---|:---|:---|:---|:---|:---|
| Protocol status §1.1 | `ecdh-sha2-nistp384` | ✓ SHOULD (RFC 9142 §3.1.3) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §1.1 | `ecdh-sha2-nistp521` | ✓ SHOULD (RFC 9142 §3.1.3) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §1.1 | `diffie-hellman-group15-sha512` | ◯ MAY (RFC 9142 §3.2.2) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §1.1 | `diffie-hellman-group16-sha512` | ✓ SHOULD (RFC 9142 §3.2.2) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §1.1 | `diffie-hellman-group-exchange-sha256` | ◯ MAY (RFC 9142 §3.2.1) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §1.4 | `hmac-sha2-512` | ◯ MAY (RFC 6668 §2) | ✓ Approved | ✅ Recommended (use up to 2032+) | — |
| Protocol status §2.1 | `ipsec-dh:group15` | ◯ MAY (RFC 8247 §1.3) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §2.1 | `ipsec-dh:group16` | ◯ MAY (RFC 8247 §1.3) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §2.1 | `ipsec-dh:group20` | ◯ MAY (RFC 8247 §1.3) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §2.1 | `ipsec-dh:group21` | ◯ MAY (RFC 8247 §1.3) | ✓ Approved | 🔜 Transitional | — |
| Protocol status §2.1 | `ipsec-dh:group26` | ◯ MAY (RFC 8247 §1.3) | ❌ Deprecated | ⊖ Not recommended | — |
| Protocol status §2.3 | `ipsec-auth:hmac-sha2-384-192` | ESP: ◯ MAY (RFC 8221 §1.2; RFC 4868)<br>IKEv2: ◯ MAY (RFC 8247 §1.3) | ✓ Approved | ✅ Recommended (use up to 2032+) | — |
| Protocol status §2.3 | `ipsec-auth:aes-xcbc-96` | ESP: ✓ SHOULD (RFC 8221 §6; RFC 3566)<br>IKEv2: ✓ SHOULD (RFC 8247 §2.3) | ⚠ Conditional | ✅ Recommended (use up to 2032+) | — |
| Protocol status §2.3 | `ipsec-auth:hmac-sha1-96` | ESP: ⚠ MUST- (RFC 8221 §6)<br>IKEv2: ⚠ MUST- (RFC 8247 §2.3) | ❌ Deprecated | ⊖ Not recommended | — |
| Protocol status §2.3 | `ipsec-auth:aes-cmac-96` | ESP: ◯ MAY (RFC 8221 §1.2; RFC 4494)<br>IKEv2: ◯ MAY (RFC 8247 §1.3) | ✓ Approved | ✅ Recommended (use up to 2032+) | — |
| Protocol status §5.1 | RSA-2048 | — | ✓ Approved | 🔜 Transitional | ✓ Permitted |
| Protocol status §7 | Key exchange (PKINIT) | ◯ MAY (RFC 4556) | ✓ Approved | ✅ Recommended | — |
| Protocol status §8.1 | `dnssec:ECDSAP384SHA384` | Use: signing ◯ MAY, validation ✓ SHOULD<br>Implement: signing ◯ MAY, validation ✓ SHOULD (IANA DNS Security Algorithm Numbers (2026-12-03); RFC 9904) | ✓ Approved | ✅ Recommended | — |
| Protocol status §8.2 | `dnssec-tsig:hmac-sha224` | Use: ◯ MAY<br>Implement: ◯ MAY (RFC 8945 §6, Table 3) | ❌ Deprecated | — | — |
| Protocol status §8.2 | `dnssec-tsig:hmac-sha384` | Use: ◯ MAY<br>Implement: ◯ MAY (RFC 8945 §6, Table 3) | ✓ Approved | ✅ Recommended | — |
| Protocol status §8.2 | `dnssec-tsig:hmac-sha512` | Use: ◯ MAY<br>Implement: ◯ MAY (RFC 8945 §6, Table 3) | ✓ Approved | ✅ Recommended | — |
<!-- AUTOGEN:END authority-divergence-medium-proto -->

---

## Minor Divergences

Mostly differences between "Recommended" and "Approved" terminology, or between
IETF SHOULD/MAY and NIST/BSI Approved. These are wording-level differences without
practical impact on security posture. Rows by direction:

<!-- AUTOGEN:BEGIN authority-divergence-minor -->
| More permissive | Stricter by one Tier | Rows |
|:---|:---|---:|
| BSI | NIST | 22 |
| BSI | CNSA + NIST | 18 |
| BSI + CNSA | NIST | 14 |
| BSI + IETF | NIST | 13 |
| BSI | IETF + NIST | 12 |
| NIST | IETF | 9 |
| CNSA | NIST | 6 |
| IETF + NIST | BSI | 3 |
| BSI + NIST | CABF | 2 |
| NIST | CNSA | 2 |
| IETF | NIST | 1 |
| NIST | BSI + CNSA | 1 |
<!-- AUTOGEN:END authority-divergence-minor -->

Common causes:

- **NIST `✓ Approved` ↔ BSI `✅ Recommended`** — BSI tends to mark PQC and modern primitives as Recommended where
  NIST uses Approved.
- **IETF `◯ MAY` ↔ NIST/BSI `✓ Approved`** — applies to many SSH and IPsec
  algorithms. IETF's neutral "MAY" doesn't carry the same endorsement as NIST/BSI's
  "Approved".
- **IETF `❌ SHOULD NOT` ↔ NIST/BSI `🚫 Disallowed`** — applies to legacy algorithms. IETF discourages but doesn't
  prohibit.
- **Multi-key-size AES rows** — patterns like `AES-[128|192|256]-MODE` carry
  CNSA = "✓ Approved (AES-256 only)" (tier 1) versus BSI ✅ Recommended (tier 0).
  Considered minor because the row covers AES-256 (CNSA-acceptable) plus weaker
  variants (CNSA-excluded).

For the full list, run `scripts/check.sh` and read the output of check 9.

---

## Improvement Candidates per Authority

The registry records where an authority leaves a question open. Read from the side of the authority, each of these
blocks is a candidate for a clarification in its next edition. The classes:

- **Ambiguous** (`ambiguous`): the authority treats the mechanism and its list should state the variant, but does
  not.
- **Pending** (`pending`): the authority has announced the inclusion.
- **Silent**: the block reads `not addressed` or carries no status. The urgency follows from the other authorities:
  one of them objects (`not recommended`, `deprecated`, `disallowed`, `broken`), one of them accepts, or none has a
  verdict. `non-approved` does not count as an objection; it is a default for unlisted objects.
- **Derived** (`basis: derived`): the authority does not address the protocol; the registry inferred the status
  from the components.
- **Period of use ended**: a recommendation with a "use up to" year that has passed; the block reads
  `not recommended` since 1 January after that year.

The query sees only objects that carry a block for the authority, and it cannot tell a deliberate omission from an
oversight. The class "silent, no other verdict" is therefore counted and not listed.

<!-- AUTOGEN:BEGIN authority-improvement-summary -->
| Class | What the Authority should do | BSI | CNSA | IETF | NIST |
|:---|:---|---:|---:|---:|---:|
| Ambiguous | State a position on a variant of a mechanism it already covers | 96 | 0 | 13 | 0 |
| Pending | Complete the announced inclusion | 3 | 0 | 0 | 0 |
| Silent, another authority objects | Say explicitly that the object is legacy or not to be used | 51 | 18 | 1 | 0 |
| Silent, another authority accepts | Evaluate the object | 42 | 34 | 2 | 0 |
| Derived | Address the protocol itself (the registry had to infer the status) | 11 | 0 | 0 | 0 |
| Period of use ended | Update or withdraw the entry | 23 | 0 | 0 | 0 |
| Silent, no other verdict | Nothing urgent; coverage gap only | 149 | 23 | 2 | 12 |
<!-- AUTOGEN:END authority-improvement-summary -->

### BSI

<!-- AUTOGEN:BEGIN authority-improvement-bsi -->
| Class | Object | Recorded | Other Authorities | Source or Note |
|:---|:---|:---|:---|:---|
| Ambiguous | ``ECIES P-256`` | ambiguous | — | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECIES P-384`` | ambiguous | — | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECIES P-521`` | ambiguous | — | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECIES secp256k1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA secp256k1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA K-283`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA K-409`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA K-571`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA B-283`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA B-409`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA B-571`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA brainpoolP256t1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA brainpoolP320t1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA brainpoolP384t1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDSA brainpoolP512t1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH K-283`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH K-409`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH K-571`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH B-283`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH B-409`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH B-571`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH brainpoolP256t1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH brainpoolP320t1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH brainpoolP384t1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``ECDH brainpoolP512t1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``dnssec-tsig:hmac-sha224`` | ambiguous | IETF conditional; NIST deprecated | `TR-02102-1 v2026-01 §5.2, Table 4.1` |
| Ambiguous | ``dnssec-tsig:hmac-md5`` | ambiguous | IETF disallowed; NIST broken | `TR-02102-1 v2026-01 §5.2, Table 4.1` |
| Ambiguous | ``secp256k1`` | ambiguous | NIST conditional | `TR-02102-1 v2026-01 Table B.3` |
| Ambiguous | ``SHA 224`` | ambiguous | CNSA disallowed; NIST deprecated | `TR-02102-1 v2026-01 Table 4.1` |
| Ambiguous | ``SHA 512-224`` | ambiguous | CNSA disallowed; NIST deprecated | `TR-02102-1 v2026-01 Table 4.1` |
| Ambiguous | ``ipsec-dh:group17`` | ambiguous | IETF conditional; NIST approved | `TR-02102-3 v2026-01 §3.2.4 Table 6` |
| Ambiguous | ``ipsec-dh:group18`` | ambiguous | IETF conditional; NIST approved | `TR-02102-3 v2026-01 §3.2.4 Table 6` |
| Ambiguous | ``ipsec-dh:group31`` | ambiguous | IETF conditional | `TR-02102-3 v2026-01 §3.2.4 Table 6` |
| Ambiguous | ``ipsec-dh:group32`` | ambiguous | IETF conditional | `TR-02102-3 v2026-01 §3.2.4 Table 6` |
| Ambiguous | ``ipsec-esp:aes-192-ctr`` | ambiguous | IETF conditional; IETF (IKEv2) conditional; NIST approved | `TR-02102-3 v2026-01 §3.3.1 Table 8, §3.2.1 Table 3` |
| Ambiguous | ``ipsec-auth:hmac-md5-96`` | ambiguous | IETF disallowed; IETF (IKEv2) disallowed; NIST broken | `TR-02102-1 v2026-01 §5.2, Table 4.1` |
| Ambiguous | ``SP800-108`` | ambiguous | NIST approved; TCG approved | `TR-02102-1 v2026-01 Table B.1` |
| Ambiguous | ``ML-KEM 512`` | ambiguous | CNSA disallowed; NIST approved | `TR-02102-1 v2026-01 Table 2.7` |
| Ambiguous | ``FrodoKEM 640`` | ambiguous | — | `TR-02102-1 v2026-01 Table 2.5` |
| Ambiguous | ``ClassicMcEliece 348864`` | ambiguous | — | `TR-02102-1 v2026-01 Table 2.6` |
| Ambiguous | ``ClassicMcEliece 348864f`` | ambiguous | — | `TR-02102-1 v2026-01 Table 2.6` |
| Ambiguous | ``ClassicMcEliece 6960119`` | ambiguous | — | `TR-02102-1 v2026-01 Table 2.6` |
| Ambiguous | ``ClassicMcEliece 6960119f`` | ambiguous | — | `TR-02102-1 v2026-01 Table 2.6` |
| Ambiguous | ``ML-DSA 44`` | ambiguous | CNSA disallowed; NIST approved | `TR-02102-1 v2026-01 Table 5.7` |
| Ambiguous | ``ML-DSA deterministic`` | ambiguous | NIST recommended | `TR-02102-1 v2026-01 Table 5.7` |
| Ambiguous | ``SPHINCS+`` | ambiguous | NIST deprecated | `TR-02102-1 v2026-01 Remark 5.11` |
| Ambiguous | ``spdm:ML-DSA-44`` | ambiguous | NIST approved | `TR-02102-1 v2026-01 Table 5.7` |
| Ambiguous | ``spdm:SLH-DSA-SHA2-128s`` | ambiguous | NIST approved | `TR-02102-1 v2026-01 Table 5.6` |
| Ambiguous | ``spdm:SLH-DSA-SHAKE-128s`` | ambiguous | NIST approved | `TR-02102-1 v2026-01 Table 5.6` |
| Ambiguous | ``spdm:SLH-DSA-SHA2-128f`` | ambiguous | NIST approved | `TR-02102-1 v2026-01 Table 5.6` |
| Ambiguous | ``spdm:SLH-DSA-SHAKE-128f`` | ambiguous | NIST approved | `TR-02102-1 v2026-01 Table 5.6` |
| Ambiguous | ``spdm:ML-KEM-512`` | ambiguous | NIST approved | `TR-02102-1 v2026-01 Table 2.7` |
| Ambiguous | ``curve25519-sha256`` | ambiguous | IETF approved | `TR-02102-4 v2026-01 §3.3 Table 2` |
| Ambiguous | ``curve25519-sha256@libssh.org`` | ambiguous | — | `TR-02102-4 v2026-01 §3.3 Table 2` |
| Ambiguous | ``diffie-hellman-group17-sha512`` | ambiguous | IETF conditional; NIST approved | `TR-02102-4 v2026-01 §3.3 Table 2` |
| Ambiguous | ``diffie-hellman-group18-sha512`` | ambiguous | IETF conditional; NIST approved | `TR-02102-4 v2026-01 §3.3 Table 2` |
| Ambiguous | ``ssh-ed25519`` | ambiguous | IETF approved; NIST deprecated | `TR-02102-4 v2026-01 §3.6 Table 5` |
| Ambiguous | ``ssh-ed448`` | ambiguous | IETF approved; NIST approved | `TR-02102-4 v2026-01 §3.6 Table 5` |
| Ambiguous | ``aes256-gcm@openssh.com`` | ambiguous | NIST approved | `TR-02102-4 v2026-01 §3.4 Table 3` |
| Ambiguous | ``aes128-gcm@openssh.com`` | ambiguous | NIST approved | `TR-02102-4 v2026-01 §3.4 Table 3` |
| Ambiguous | ``aes256-cbc`` | ambiguous | IETF conditional; NIST approved | `TR-02102-4 v2026-01 §3.4 Table 3` |
| Ambiguous | ``hmac-sha2-256-etm@openssh.com`` | ambiguous | NIST approved | `TR-02102-4 v2026-01 §3.5 Table 4` |
| Ambiguous | ``hmac-sha2-512-etm@openssh.com`` | ambiguous | NIST approved | `TR-02102-4 v2026-01 §3.5 Table 4` |
| Ambiguous | ``hmac-md5`` | ambiguous | IETF conditional; NIST broken | `TR-02102-1 v2026-01 §5.2, Table 4.1` |
| Ambiguous | ``hmac-md5-96`` | ambiguous | IETF conditional; NIST broken | `TR-02102-1 v2026-01 §5.2, Table 4.1` |
| Ambiguous | ``AES OFB`` | ambiguous | NIST approved | `TR-02102-1 v2026-01 Table 3.2` |
| Ambiguous | ``AES CFB128`` | ambiguous | NIST approved | `TR-02102-1 v2026-01 Table 3.2` |
| Ambiguous | ``TLS_DH_anon_WITH_AES_128_CBC_SHA256`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_DH_anon_WITH_AES_256_CBC_SHA256`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_DH_anon_WITH_AES_128_GCM_SHA256`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_DH_anon_WITH_AES_256_GCM_SHA384`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_DHE_PSK_WITH_NULL_SHA256`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_DHE_PSK_WITH_NULL_SHA384`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_RSA_PSK_WITH_NULL_SHA256`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_RSA_PSK_WITH_NULL_SHA384`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_AES_128_CCM_8_SHA256`` | ambiguous | IANA not recommended; NIST approved | `TR-02102-2 v2026-01 §3.4.4 Table 13` |
| Ambiguous | ``TLS_ECDHE_PSK_WITH_NULL_SHA256`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_ECDHE_PSK_WITH_NULL_SHA384`` | ambiguous | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_DHE_RSA_WITH_AES_128_CCM_8`` | ambiguous | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_DHE_RSA_WITH_AES_256_CCM_8`` | ambiguous | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`` | ambiguous | IANA not recommended; NIST approved | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8`` | ambiguous | IANA not recommended; NIST approved | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.3.1 Tables 3 to 5` |
| Ambiguous | ``tls-group:x25519`` | ambiguous | IANA recommended | `TR-02102-2 v2026-01 §3.3.2 Table 6, §3.4.2 Table 10` |
| Ambiguous | ``tls-group:x448`` | ambiguous | IANA recommended | `TR-02102-2 v2026-01 §3.3.2 Table 6, §3.4.2 Table 10` |
| Ambiguous | ``tls-group:ffdhe6144`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.3.2 Table 6, §3.4.2 Table 10` |
| Ambiguous | ``tls-group:ffdhe8192`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.3.2 Table 6, §3.4.2 Table 10` |
| Ambiguous | ``tls-group:MLKEM512`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.3.2 Table 6, §3.4.2 Table 10` |
| Ambiguous | ``tls-group:MLKEM768`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.3.2 Table 6, §3.4.2 Table 10` |
| Ambiguous | ``tls-group:MLKEM1024`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.3.2 Table 6, §3.4.2 Table 10` |
| Ambiguous | ``tls-group:X25519MLKEM768`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.3.2 Table 6, §3.4.2 Table 10` |
| Ambiguous | ``tls-sig:ed25519`` | ambiguous | IANA recommended | `TR-02102-2 v2026-01 §3.4.3 Tables 11 and 12` |
| Ambiguous | ``tls-sig:ed448`` | ambiguous | IANA recommended | `TR-02102-2 v2026-01 §3.4.3 Tables 11 and 12` |
| Ambiguous | ``tls-sig:mldsa44`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.4.3 Tables 11 and 12` |
| Ambiguous | ``tls-sig:mldsa65`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.4.3 Tables 11 and 12` |
| Ambiguous | ``tls-sig:mldsa87`` | ambiguous | IANA not recommended | `TR-02102-2 v2026-01 §3.4.3 Tables 11 and 12` |
| Pending | ``HQC`` | pending | — | `TR-02102-1 v2026-01 §2.4.4` |
| Pending | ``tls-group:SecP256r1MLKEM768`` | pending | IANA not recommended | `TR-02102-2 v2026-01 §3.4.2` |
| Pending | ``tls-group:SecP384r1MLKEM1024`` | pending | IANA not recommended | `TR-02102-2 v2026-01 §3.4.2` |
| Silent, another authority objects | ``Ed25519`` | not addressed | NIST deprecated | `Not in TR-02102-1` |
| Silent, another authority objects | ``dnssec:ED25519`` | not addressed | NIST deprecated | `TR-02102-1 and TR-02102-2 v2026-01` |
| Silent, another authority objects | ``MD5`` | not addressed | NIST broken | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``MD4`` | not addressed | NIST broken | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``MD2`` | not addressed | NIST broken | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``MD6`` | not addressed | NIST deprecated | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``ipsec-esp:3des-cbc`` | not addressed | IETF deprecated; NIST disallowed | `Triple DES is named in neither TR-02102-1 nor TR-02102-3; Tables 3 and 8 list AES only.` |
| Silent, another authority objects | ``ipsec-esp:des-cbc`` | not addressed | IETF disallowed; IETF (IKEv2) disallowed; NIST broken | `DES is named in neither TR-02102-1 nor TR-02102-3; Tables 3 and 8 list AES only.` |
| Silent, another authority objects | ``PBKDF1`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``krb:des-cbc-md5`` | not addressed | IETF deprecated; NIST broken | `TR-02102-1 and TR-02102-2 v2026-01` |
| Silent, another authority objects | ``CBC-MAC`` | not addressed | NIST deprecated | `Named in TR-02102-1 only as the component of CCM; not treated as a message authentication code of its own.` |
| Silent, another authority objects | ``SIKE`` | not addressed | NIST broken | `TR-02102-1 and TR-02102-2 v2026-01` |
| Silent, another authority objects | ``Rainbow`` | not addressed | NIST broken | `TR-02102-1 and TR-02102-2 v2026-01` |
| Silent, another authority objects | ``GeMSS`` | not addressed | NIST broken | `TR-02102-1 and TR-02102-2 v2026-01` |
| Silent, another authority objects | ``CRYSTALS-Kyber`` | not addressed | NIST deprecated | `pre-standard; not a TR-02102 recommended mechanism` |
| Silent, another authority objects | ``CRYSTALS-Dilithium`` | not addressed | NIST deprecated | `pre-standard; not a TR-02102 recommended mechanism` |
| Silent, another authority objects | ``Falcon`` | not addressed | NIST deprecated | `pre-standard; not a TR-02102 recommended mechanism` |
| Silent, another authority objects | ``NewHope`` | not addressed | NIST deprecated | `not a TR-02102 recommended mechanism` |
| Silent, another authority objects | ``qTESLA`` | not addressed | NIST deprecated | `not a TR-02102 recommended mechanism` |
| Silent, another authority objects | ``SPHINCS-256`` | not addressed | NIST deprecated | `not a TR-02102 recommended mechanism` |
| Silent, another authority objects | ``AIMer`` | not addressed | NIST deprecated | `not a TR-02102 recommended mechanism` |
| Silent, another authority objects | ``HAETAE`` | not addressed | NIST deprecated | `not a TR-02102 recommended mechanism` |
| Silent, another authority objects | ``Dual_EC_DRBG`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``Yarrow`` | not addressed | NIST deprecated | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``RC4-PRNG`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``MT19937`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``PCG`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``LCG`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``SplitMix64`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``ISAAC`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``ANSIX931`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``Xoshiro`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``Xoroshiro`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``A5/1`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``A5/2`` | not addressed | NIST broken | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``3des-cbc`` | not addressed | NIST disallowed | `Triple DES is named in neither TR-02102-1 nor TR-02102-4; Table 3 lists AES only.` |
| Silent, another authority objects | ``AES-FF3`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``2TDEA`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``3DES`` | not addressed | NIST disallowed; TCG deprecated | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``3DES-TKW`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``DES`` | not addressed | NIST broken | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``Blowfish`` | not addressed | NIST deprecated | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``IDEA`` | not addressed | NIST deprecated | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``CAST5`` | not addressed | NIST deprecated | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``RC2`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``RC5`` | not addressed | NIST deprecated | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``RC4`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``Skipjack`` | not addressed | NIST disallowed | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``FEAL`` | not addressed | NIST broken | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``PANAMA`` | not addressed | NIST broken | `Not addressed in TR-02102-1` |
| Silent, another authority objects | ``CMEA`` | not addressed | NIST broken | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``KAS1`` | not addressed | CNSA transitional; NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``EdDSA`` | not addressed | NIST approved | `Not in TR-02102-1` |
| Silent, another authority accepts | ``Ed448`` | not addressed | NIST approved | `Not in TR-02102-1` |
| Silent, another authority accepts | ``MQV`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``ECDAA`` | not addressed | TCG approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``dnssec:ED448`` | not addressed | IETF conditional; NIST approved | `TR-02102-1 and TR-02102-2 v2026-01` |
| Silent, another authority accepts | ``dnssec-tsig:gss-tsig`` | not addressed | IETF conditional; NIST approved | `TR-02102-1 and TR-02102-2 v2026-01` |
| Silent, another authority accepts | ``SHAKE128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``SHAKE256`` | not addressed | NIST approved | `Named in TR-02102-1 only within the SLH-DSA-SHAKE parameter sets; not treated as a hash function.` |
| Silent, another authority accepts | ``cSHAKE128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``cSHAKE256`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``TupleHash128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``TupleHash256`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``TupleHashXOF128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``TupleHashXOF256`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``ParallelHash128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``ParallelHash256`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``ParallelHashXOF128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``ParallelHashXOF256`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``Ascon-Hash256`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``Ascon-XOF128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``Ascon-CXOF128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``ANSI-KDF-X9.42`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``ANSI-KDF-X9.63`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``PBKDF2`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``MGF1`` | not addressed | NIST approved; TCG approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``PBES2`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``KMACXOF128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``KMACXOF256`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``Poly1305`` | not addressed | NIST conditional | `Not in TR-02102-1` |
| Silent, another authority accepts | ``Hash_DRBG`` | not addressed | NIST approved | `Not addressed in TR-02102-1; BSI uses AIS 20/31 framework` |
| Silent, another authority accepts | ``HMAC_DRBG`` | not addressed | NIST approved | `Not addressed in TR-02102-1; BSI uses AIS 20/31 framework` |
| Silent, another authority accepts | ``CTR_DRBG`` | not addressed | NIST approved | `Not addressed in TR-02102-1; BSI uses AIS 20/31 framework` |
| Silent, another authority accepts | ``RBG1`` | not addressed | NIST approved | `Not addressed in TR-02102-1; BSI uses AIS 20/31 framework` |
| Silent, another authority accepts | ``RBG2`` | not addressed | NIST approved | `Not addressed in TR-02102-1; BSI uses AIS 20/31 framework` |
| Silent, another authority accepts | ``RBG3`` | not addressed | NIST approved | `Not addressed in TR-02102-1; BSI uses AIS 20/31 framework` |
| Silent, another authority accepts | ``RBGC`` | not addressed | NIST approved | `Not addressed in TR-02102-1; BSI uses AIS 20/31 framework` |
| Silent, another authority accepts | ``SP800-90B`` | not addressed | NIST approved | `Not addressed in TR-02102-1; BSI uses AIS 20/31 framework` |
| Silent, another authority accepts | ``AES-KW`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``AES-KWP`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``AES-FF1`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Silent, another authority accepts | ``Ascon-AEAD128`` | not addressed | NIST approved | `Not addressed in TR-02102-1` |
| Derived | ``TLS12-PRF`` | recommended | NIST approved | `TR-02102-2 v2026-01 §3.3.1` |
| Derived | ``TLS13-HKDF`` | recommended | NIST recommended | `TR-02102-2 v2026-01 §3.4.4` |
| Derived | ``SSH-KDF`` | recommended | NIST approved | `TR-02102-4 v2026-01 §3.3` |
| Derived | ``krb:aes128-cts-hmac-sha1-96`` | not recommended | NIST deprecated | `TR-02102-1 v2026-01 Remark 4.2, Tables 3.1 and 3.2` |
| Derived | ``krb:aes256-cts-hmac-sha1-96`` | not recommended | NIST deprecated | `TR-02102-1 v2026-01 Remark 4.2, Tables 3.1 and 3.2` |
| Derived | ``krb:aes128-cts-hmac-sha256-128`` | recommended | NIST approved | `TR-02102-1 v2026-01 Tables 3.1, 3.2, 4.1 and 5.1` |
| Derived | ``krb:aes256-cts-hmac-sha384-192`` | recommended | NIST approved | `TR-02102-1 v2026-01 Tables 3.1, 3.2, 4.1 and 5.1` |
| Derived | ``krb:des3-cbc-sha1-kd`` | not recommended | IETF deprecated; NIST disallowed | `TR-02102-1 v2026-01 Remark 4.2` |
| Derived | ``krb:hmac-sha1`` | not recommended | NIST deprecated | `TR-02102-1 v2026-01 Remark 4.2` |
| Derived | ``krb:hmac-sha256-128`` | recommended | NIST approved | `TR-02102-1 v2026-01 Tables 4.1 and 5.1` |
| Derived | ``krb:hmac-sha384-192`` | recommended | NIST approved | `TR-02102-1 v2026-01 Tables 4.1 and 5.1` |
| Period of use ended | ``TLS_DH_DSS_WITH_AES_128_CBC_SHA256`` | not recommended | IANA deprecated; NIST disallowed | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_DH_RSA_WITH_AES_128_CBC_SHA256`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_DH_DSS_WITH_AES_256_CBC_SHA256`` | not recommended | IANA deprecated; NIST disallowed | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_DH_RSA_WITH_AES_256_CBC_SHA256`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_DH_RSA_WITH_AES_128_GCM_SHA256`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_DH_RSA_WITH_AES_256_GCM_SHA384`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_DH_DSS_WITH_AES_128_GCM_SHA256`` | not recommended | IANA deprecated; NIST disallowed | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_DH_DSS_WITH_AES_256_GCM_SHA384`` | not recommended | IANA deprecated; NIST disallowed | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_RSA_PSK_WITH_AES_128_GCM_SHA256`` | not recommended | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1.3 Table 5` |
| Period of use ended | ``TLS_RSA_PSK_WITH_AES_256_GCM_SHA384`` | not recommended | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1.3 Table 5` |
| Period of use ended | ``TLS_RSA_PSK_WITH_AES_128_CBC_SHA256`` | not recommended | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1.3 Table 5` |
| Period of use ended | ``TLS_RSA_PSK_WITH_AES_256_CBC_SHA384`` | not recommended | IANA deprecated | `TR-02102-2 v2026-01 §3.3.1.3 Table 5` |
| Period of use ended | ``TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384`` | not recommended | IANA deprecated; NIST approved | `TR-02102-2 v2026-01 §3.3.1.2 Table 4` |
| Period of use ended | ``tls-sig:rsa_pkcs1_sha256`` | not recommended | IANA recommended | `TR-02102-2 v2026-01 §3.4.3 Table 12 (signature_algorithms_cert; PKCS #1 v1.5)` |
| Period of use ended | ``tls-sig:rsa_pkcs1_sha384`` | not recommended | IANA recommended | `TR-02102-2 v2026-01 §3.4.3 Table 12 (signature_algorithms_cert; PKCS #1 v1.5)` |
| Period of use ended | ``tls-sig:rsa_pkcs1_sha512`` | not recommended | IANA recommended | `TR-02102-2 v2026-01 §3.4.3 Table 12 (signature_algorithms_cert; PKCS #1 v1.5)` |
<!-- AUTOGEN:END authority-improvement-bsi -->

### CNSA

<!-- AUTOGEN:BEGIN authority-improvement-cnsa -->
| Class | Object | Recorded | Other Authorities | Source or Note |
|:---|:---|:---|:---|:---|
| Silent, another authority objects | ``PBKDF1`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``CBC-MAC`` | no status | NIST deprecated | `Not in CNSA 2.0` |
| Silent, another authority objects | ``Dual_EC_DRBG`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``Yarrow`` | no status | NIST deprecated | `Not in CNSA 2.0` |
| Silent, another authority objects | ``dev-urandom`` | no status | BSI not recommended | `Not in CNSA 2.0` |
| Silent, another authority objects | ``RC4-PRNG`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``MT19937`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``PCG`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``LCG`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``SplitMix64`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``ISAAC`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``ANSIX931`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``Xoshiro`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``Xoroshiro`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``A5/1`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``A5/2`` | no status | NIST broken | `Not in CNSA 2.0` |
| Silent, another authority objects | ``AES-FF3`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority objects | ``3DES-TKW`` | no status | NIST disallowed | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``CatKDF`` | no status | BSI recommended | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``KeyCombine`` | no status | BSI recommended | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``SP800-108`` | no status | NIST approved; TCG approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``SP800-56C`` | no status | BSI recommended; NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``ANSI-KDF-X9.42`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``ANSI-KDF-X9.63`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``TLS12-PRF`` | no status | BSI recommended; NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``TLS13-HKDF`` | no status | BSI recommended; NIST recommended | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``IKEv2-PRF`` | no status | BSI recommended; NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``SSH-KDF`` | no status | BSI recommended; NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``PBKDF2`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``Argon2id`` | no status | BSI recommended | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``MGF1`` | no status | NIST approved; TCG approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``PBES2`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``AES-CMAC`` | no status | BSI recommended; NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``KMAC128`` | no status | BSI recommended; NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``KMAC256`` | no status | BSI recommended; NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``KMACXOF128`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``KMACXOF256`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``Poly1305`` | no status | NIST conditional | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``GMAC`` | no status | BSI recommended; NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``Hash_DRBG`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``HMAC_DRBG`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``CTR_DRBG`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``RBG1`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``RBG2`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``RBG3`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``RBGC`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``SP800-90B`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``BCryptGenRandom`` | no status | BSI conditional | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``dev-random`` | no status | BSI recommended | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``AES-KW`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``AES-KWP`` | no status | NIST approved | `Not in CNSA 2.0` |
| Silent, another authority accepts | ``AES-FF1`` | no status | NIST approved | `Not in CNSA 2.0` |
<!-- AUTOGEN:END authority-improvement-cnsa -->

### IETF

<!-- AUTOGEN:BEGIN authority-improvement-ietf -->
| Class | Object | Recorded | Other Authorities | Source or Note |
|:---|:---|:---|:---|:---|
| Ambiguous | ``ipsec-esp:aes-256-ccm`` | ambiguous | BSI recommended; IETF (IKEv2) conditional; NIST approved | `RFC 8221 §5` |
| Ambiguous | ``krb:aes128-cts-hmac-sha1-96`` | ambiguous | BSI not recommended; NIST deprecated | `RFC 3962` |
| Ambiguous | ``krb:aes256-cts-hmac-sha1-96`` | ambiguous | BSI not recommended; NIST deprecated | `RFC 3962` |
| Ambiguous | ``krb:aes128-cts-hmac-sha256-128`` | ambiguous | BSI recommended; NIST approved | `RFC 8009` |
| Ambiguous | ``krb:aes256-cts-hmac-sha384-192`` | ambiguous | BSI recommended; NIST approved | `RFC 8009` |
| Ambiguous | ``krb:hmac-sha1`` | ambiguous | BSI not recommended; NIST deprecated | `RFC 3962` |
| Ambiguous | ``krb:hmac-sha256-128`` | ambiguous | BSI recommended; NIST approved | `RFC 8009` |
| Ambiguous | ``krb:hmac-sha384-192`` | ambiguous | BSI recommended; NIST approved | `RFC 8009` |
| Ambiguous | ``x509v3-ecdsa-sha2-nistp256`` | ambiguous | BSI recommended; NIST deprecated | `RFC 6187` |
| Ambiguous | ``x509v3-ecdsa-sha2-nistp384`` | ambiguous | BSI recommended; NIST approved | `RFC 6187` |
| Ambiguous | ``x509v3-ecdsa-sha2-nistp521`` | ambiguous | BSI recommended; NIST approved | `RFC 6187` |
| Ambiguous | ``aes256-gcm@openssh.com`` | ambiguous | NIST approved | `RFC 5647` |
| Ambiguous | ``aes128-gcm@openssh.com`` | ambiguous | NIST approved | `RFC 5647` |
| Silent, another authority objects | ``chacha20-poly1305@openssh.com`` | not addressed | BSI not recommended | `RFC 4253; RFC 9142` |
| Silent, another authority accepts | ``hmac-sha2-256-etm@openssh.com`` | not addressed | NIST approved | `RFC 4253; RFC 9142` |
| Silent, another authority accepts | ``hmac-sha2-512-etm@openssh.com`` | not addressed | NIST approved | `RFC 4253; RFC 9142` |
<!-- AUTOGEN:END authority-improvement-ietf -->

### NIST

<!-- AUTOGEN:BEGIN authority-improvement-nist -->
No candidates in the listed classes.
<!-- AUTOGEN:END authority-improvement-nist -->

---

## Reconciliation Guidance

When NIST, BSI, and CNSA all agree → use the algorithm without restrictions.

When they disagree, choose based on the deployment context:

| Context | Authority to follow | Rationale |
|:---|:---|:---|
| US National Security Systems (NSS) | **CNSA 2.0** | CNSA is mandatory for all US federal NSS; NIST baseline is *insufficient* |
| US federal civilian / FIPS 140-3 | **NIST** | Transition schedule of 2026-12-30 (SP 800-131A Rev 3) + SP 800-57; CNSA optional for non-NSS |
| German / EU enterprise / eIDAS | **BSI** | TR-02102-1 is the German baseline; NIST + BSI typically aligned |
| Public-trust web PKI | **CABF + NIST** | CA/Browser Forum BR is mandatory; NIST baseline complementary |
| Protocol implementations (SSH, IPsec, DNSSEC, TSIG) | **IETF + the strictest of NIST/BSI/CNSA** | IETF defines the protocol; algorithm policy adds restrictions |
| New designs (no legacy constraints) | **Strictest of {NIST, BSI, CNSA}** | Future-proofing |
| Migration of legacy systems | **NIST migration deadlines** | NIST is typically earlier than BSI; plan for the earlier date |

---

## Sources

- [`cryptographic-algorithm-status.md`](cryptographic-algorithm-status.md) — algorithm-level NIST + BSI + CNSA guidance
- [`cryptographic-protocol-status.md`](cryptographic-protocol-status.md) — protocol-level IETF + NIST + BSI + CABF guidance
- `scripts/validate_consistency.py` (check #9) — automated divergence detection
- IETF RFCs: 9142 (SSH KEX), 8332 (SSH RSA-SHA2), 8709 (SSH Ed25519), 5656 (SSH ECDSA),
  4344 (SSH CTR), 5647 (SSH AES-GCM), 6668 (SSH HMAC-SHA2), 4253 (SSH-2 transport),
  8221 (IPsec ESP/AH algorithms), 8247 (IKEv2 algorithms), 8624 (DNSSEC algorithms),
  8945 (TSIG), 6649 (Kerberos DES deprecation), 8429 (Kerberos 3DES/RC4 deprecation),
  8009 (Kerberos AES-SHA2), 4556 (Kerberos PKINIT)
- NIST: SP 800-131A Rev 2 (algorithm transitions), SP 800-57 Part 3 Rev 1
  (PKI/S/MIME/Kerberos/DNSSEC), SP 800-186 (curves), SP 800-90A Rev 1 (DRBGs),
  SP 800-208 (stateful HBS), FIPS 197 (AES), FIPS 180-4 (SHA-2), FIPS 186-5 (DSA/ECDSA),
  FIPS 202 (SHA-3), FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- BSI: TR-02102-1 v2026-01 (cryptographic mechanisms), TR-02102-3 v2026-01 (IPsec),
  TR-02102-4 v2026-01 (SSH)
- NSA CNSA 2.0: Cybersecurity Advisory PP-22-1338, "Announcing the Commercial
  National Security Algorithm Suite 2.0", September 2022
- CA/Browser Forum: Baseline Requirements (BR) §6.1.5 (CA key size and algorithm requirements)
