# NIST Transition Revision 2026-12-30

Plan for revising the repository after NIST replaced its transition schedule on 2026-12-30. Status: **draft for
co-authoring; steps 1 (schema analysis) and 2 (model extensions, including authority terms) done on 2027-01-01,
see sections 4.1, 4.2 and 4.4; no posture or entry changed yet.**

## 1. Trigger and Sources

| Source | Date | Local copy | Content |
|:---|:---|:---|:---|
| USG Follow-Up Joint Statement on Post-Quantum Cryptography (ODNI, ONCD, NSA, CISA, NIST) | 2026-12-30 | `.downloads/USG Follow-Up Joint Statement on Post-Quantum Cryptography.pdf` | Four algorithm groups to migrate on an accelerated timeline; no dates |
| NIST Cryptographic Algorithm Transitions, <https://csrc.nist.gov/projects/crypto-transitions> | updated 2026-12-30 | — | Revised schedule; "supersede[s] the transition guidelines in SP 800-131A and NIST IR 8547" |
| NIST status catalogue `crypto-status.json` (dataset 0.1.0, schema 0.3.0, 78 records, 37 sources) | 2026-12-30 | `.downloads/crypto-status.json`, `.downloads/crypto-status.schema.json` | The schedule per algorithm, parameter value and use, with citations |

Not yet read: the joint statement of 2026-12-02, the NSA CSA "Immediate Actions Push Toward PQC" (2026-12-01),
Executive Order 14412, and the two CSV exports of the catalogue. `nsa.gov` refuses automated fetches; those documents
need a manual download into `.downloads/`.

### 1.1 The revised Schedule in Short

| Algorithms | New protection | Processing |
|:---|:---|:---|
| ECDSA / ECDH / ECMQV on P-224, P-256, K/B-233, K/B-283; EdDSA on edwards25519 | deprecated through 2027, disallowed from 2028 | legacy use from 2028 |
| ECDSA / ECDH / ECMQV on P-384, P-521; EdDSA on edwards448; RSA ≥ 2048 (PKCS1-v1_5, PSS, OAEP, KAS1/2); safe-prime FFDH / MQV ≥ 2048 | acceptable through 2028, deprecated 2029–2032, disallowed from 2033 | legacy use from 2033 |
| ECDSA / ECDH / ECMQV on K/B-409, K/B-571 | deprecated through 2032, disallowed from 2033 | legacy use from 2033 |
| DSA; RSA X9.31; RSA < 2048; P-192, K/B-163; FFDH / MQV with FIPS 186-type parameters or p < 2048; schemes not conforming to SP 800-56A / 56B (e.g. RSAES-PKCS1-v1_5 key transport) | disallowed | legacy use |
| SHA-1 outside signatures, SHA-224, SHA-512/224, SHA3-224, and HMAC / KDF / DRBG built on them; HMAC / KMAC keys of 112 to 127 bits | deprecated (keys: acceptable) through 2030, disallowed from 2031 | legacy use from 2031 |
| SHA-1 for signatures; TDEA; AES-ECB encryption; FF3; FF1 with domain < 1,000,000; TDEA key wrap; unauthenticated key encryption | disallowed | legacy use |
| AES with a separate authentication method as key wrap | wrap deprecated | unwrap acceptable |
| AES, SHA-2 / SHA-3 ≥ 256, SHAKE / cSHAKE, SP 800-185 functions, Ascon, ML-KEM, ML-DSA, SLH-DSA, LMS / HSS / XMSS / XMSS^MT, AES-KW / KWP, CMAC / GMAC with AES, SP 800-90 RBGs | acceptable | acceptable |

The joint statement adds, without dates: DSA, deprecated Diffie-Hellman groups ("such as IKE groups 22, 23 and 24")
and elliptic-curve pairing-based cryptography are "the most vulnerable and should be mitigated immediately";
prime-field curves other than P-384 and P-521 "should be quickly transitioned".

## 2. Decisions

| # | Decision | State |
|:---|:---|:---|
| D1 | The revised timeline is taken as given; it replaces SP 800-131A Rev 2 and the IR 8547 IPD as the basis of every `nist:` posture | decided 2027-01-01 |
| D2 | One NIST status per object: the status for **new protection** (sign, encrypt, initiate, derive, generate). The legacy-use rule for processing is kept in the `note` | decided 2027-01-01 |
| D3 | The registry model stays richer than the NIST catalogue; no catalogue content may be lost (step 2 proves it) | decided 2027-01-01 |
| D4 | The decision of 2026-10-04 (`nist: transitional until 2035` with an IR 8547 IPD note) is superseded by D1 | follows from D1 |
| D5 | Multi-phase timelines: `status` + `until` hold the phase in force; an optional structured `phases:` list records all phases; a check compares `status` with the phase for the current date | decided 2027-01-01 |
| D6 | The catalogue snapshot and its schema are committed under `sources/nist/` | decided 2027-01-01 |
| D7 | The joint statement's urgency tiers are a note plus citation on the `nist:` block; no new authority id | decided 2027-01-01 |
| D8 | All model extensions E1 to E8 of section 4.1.6 are adopted now | decided 2027-01-01 |
| D9 | Each authority's own term is preserved (`term`); the normalized `status` is derived from it through a per-authority vocabulary (extension E9, section 4.4). Scope now: NIST; the other authorities follow in a later tranche | decided 2027-01-01 |
| D10 | The IETF `level` is folded into `term`; `status` is derived through a vocabulary of `ietf` and `ietf-ikev2` (section 4.15) | decided 2027-01-01 |

## 3. Steps

### 3.1 Step 0: Baseline

- [ ] Close sync-audit step 5 bookkeeping and have the current green state committed, so that this revision starts
  from a clean tree in both repositories.
- [ ] Record the baseline: `scripts/check.sh --tests` result, entry / OID / test counts, the divergence statistics
  (MAJOR / MEDIUM / minor) and a dump of every `nist:` block (entry, parameter value, implicit parameter, composite)
  as `before` state for the no-information-loss diff.

### 3.2 Step 1: Schema Analysis: can the Registry capture everything NIST publishes?

Goal: a field-by-field mapping of `crypto-status.schema.json` onto the registry model, each NIST concept classified as
**captured**, **captured in free text only**, or **gap**, with a model extension proposed for every gap. Output: a
section in this file plus a generated mapping table.

| NIST concept | Schema location | Question for the registry |
|:---|:---|:---|
| Status terms (acceptable, deprecated, legacy-use, disallowed; legacy-use `kind_of` disallowed) | `status_terms` | Mapping onto the ten registry statuses; is `legacy-use` a status, a flag or a note (D2 says note)? |
| Status per use (18 uses; required and optional uses per function) | `uses`, `functions`, `statusEntry.uses` | D2 collapses uses; which records lose information by that (e.g. key wrap: wrap deprecated, unwrap acceptable; SHA-1: sign disallowed, apply deprecated)? |
| Timeline of dated phases (`from` / `until`, inclusive days) | `phase` | One `status` + `until` year today; see D5 |
| Status scoped by parameter values, including ranges (`gte`, `lt`) on measured parameters (modulus, p, key strength, domain size) | `statusEntry.parameters`, `range`, `openRange` | Registry has value-level and rule-based postures; can it express `modulus_bits ≥ 2048`, `112 ≤ key_strength < 128`, and combinations of two parameters (hash × key strength, PRF × hash)? |
| Typed conditions (usage-limit, conformance, recommendation, legacy-provenance, note) with their own citation | `condition` | Registry has `condition`, `requires`, `note`; are the types distinguishable? |
| Citation: source id, locator (section, table, printed page, anchor), verbatim quote | `citation`, `locator`, `sourceRef` | Registry has a free-text `source`; quote and locator granularity |
| Source register: designation, title, maturity (final / withdrawn / living), published, DOI, `supersedes` | `source` | Registry has no source register; documents are cited by string |
| Identifiers: OID, IANA code points per registry, CycloneDX family / name, NIST code points (PIV), each fixing parameter values and naming other records | `identifiers` | Compare with `oid`, `oidMap`, `oids`, `registries:`; do all catalogue OIDs and IANA values exist in the registry? |
| Security strength and post-quantum security category, per record and per parameter value; strength tables for measured parameters | `strength`, `parameter.strength_table` | Where does the registry record strength and category? |
| `quantum_vulnerable` | `record` | Registry equivalent (category / lifecycle / a flag)? |
| Names and aliases per record and per parameter value (`common_name`) | `record.names`, `aliases`, `parameterValueEntry` | Compare with `prefix`, `aliases`, curve redirects |
| `specified_in`, `related` (with note) | `record`, `reference` | Registry `remarks` / sources |
| Protocol records and components (declared in the schema, empty in dataset 0.1.0) | `component`, `component_roles`, `record.protocols` | Forward look: composite entries |
| Stable record ids, dataset and schema versions | `record.id`, `dataset` | Provenance of an ingested posture |

Method:

- [x] `tools` script (task folder under `.scratch/`, promoted to `scripts/` if it becomes a check) that walks the
  catalogue and lists every distinct field path with its value count, so that no field is overlooked.
- [x] Map each of the 78 records to registry entries and parameter values; list catalogue records without a registry
  entry (candidates: `rsa-kas`, `ffmqv`, `kda-onestep`, `kda-twostep`, `key-encryption`, `tdea-tkw`, `cbc-cs1..3`,
  `ascon-cxof128`, `entropy-source`, `rbg-construction`, the three `*-nonconforming` records) — the coverage mandate
  requires an entry for each.
- [x] Compare identifiers: every OID, IANA value and CycloneDX name of the catalogue against the registry; report
  missing and conflicting values.
- [ ] **Round-trip proof of D3:** a script derives the catalogue's status rows (record, parameter scope, use,
  timeline) from the registry and diffs them against `crypto-status.json`. Anything that cannot be derived is a gap.
- [x] Decide per gap: extend the model, or accept free text. Proposed extensions are listed in this file before any
  YAML is touched.

### 3.3 Step 2: Model Decisions and Extensions

Depends on step 1. Expected topics:

- [x] **D5, multi-phase timelines.** Recommendation: keep `status` + `until` as the phase in force on the day of the
  edit (validator unchanged) and add an optional structured `phases:` list to the authority block that records all
  phases with their dates; a new check fails when `status` / `until` no longer match the phase for the current date,
  so a posture cannot go stale silently on 2028-01-01, 2029-01-01, 2031-01-01 and 2033-01-01.
- [x] Status mapping (superseded by D9, section 4.4): acceptable → `approved` (`recommended` where NIST names a default: ML-KEM-768, ML-DSA-65);
  deprecated → `deprecated` with `until`; disallowed and legacy-use → `disallowed`, legacy-use with the processing
  rule in the `note` (D2). Is `transitional` still used for any NIST posture?
- [x] Use-dependent records that D2 cannot express in one status: list them from step 1 and decide each.
- [x] Hybrid and dual-signature allowance ("can still be one input to an approved composite key-establishment
  technique" / "one component of a dual signature"): where it is recorded, and its effect on the composite and hybrid
  entries.
- [ ] Update all places that define the model together: registry `README.md`, the three `VALID_STATUSES` copies,
  `management/registry-design-v2.md`, `management/registry-lifecycle-taxonomy.md`.

### 3.4 Step 3: Registry Revision (`cr-*.yaml`)

Per file, diffed against the baseline dump; superseded values are kept in the `note` ("previously: …") in line with
the no-information-loss rule.

- [ ] `cr-asymmetric.yaml`: RSA (signature, OAEP, KAS, PKCS1-v1_5 key transport, X9.31), DSA, ECDSA, ECDH, ECMQV,
  EdDSA, FFDH / MQV; the 14 `transitional until 2035` blocks; curve-typed postures.
- [ ] `cr-ecc-curves.yaml`: NIST postures per curve (P, K, B, Edwards); curves outside the catalogue (brainpool,
  secp256k1, Curve25519 / X25519, X448, pairing curves) — derive from the strength rule the catalogue cites (FIPS 140
  IG Annex C.A) or record as not addressed; REVIEW where unclear.
- [ ] `cr-hash-functions.yaml`, `cr-macs.yaml`, `cr-kdfs.yaml`, `cr-rngs.yaml`: the 112-bit group (2030 / 2031),
  HMAC / KMAC key strength, Ascon-Hash256 with HMAC, KDF and DRBG rows. Resolves the two SHA-224 / SHA-512/224 REVIEW
  notes of the sync audit.
- [ ] `cr-symmetric-ciphers.yaml`: TDEA, ECB, FF1 / FF3, key wrap, CBC-CS, Ascon-AEAD128, XTS.
- [ ] `cr-pqc.yaml`: ML-KEM, ML-DSA, SLH-DSA, LMS / HSS / XMSS / XMSS^MT (all acceptable; defaults).
- [ ] Composites (`cr-tls.yaml`, `cr-ssh.yaml`, `cr-ipsec.yaml`, `cr-x509.yaml`, `cr-dnssec.yaml`,
  `cr-kerberos.yaml`, `cr-spdm.yaml`): NIST postures that follow from their components; citations of SP 800-131A
  Rev 2 and the IR 8547 IPD.
- [ ] New entries for catalogue records without a registry entry (from step 1).
- [ ] Source strings: every `nist:` block cites the revised schedule (catalogue record id and dataset version) and,
  where the catalogue gives one, the SP 800-131A Rev 3 locator.

### 3.5 Step 4: Joint Statement Items

Done 2027-01-01, results in section 4.9.

- [x] Deprecated Diffie-Hellman groups: verify coverage of IKE groups 22, 23, 24 (RFC 5114) in `cr-ipsec.yaml` and
  the DH parameter vocabulary; add what is missing.
- [x] Pairing-based cryptography: `curve/pairing` entries (BN, BLS12) and the algorithms using them (ECDAA, BLS
  signatures); record the "most vulnerable, mitigate immediately" assessment.
- [x] **D7:** the statement is a joint USG document, not a NIST schedule. Options: a `note` on the `nist:` and `cnsa:`
  blocks, or a new authority id for the statement. Recommendation: note plus source citation on `nist:` (NIST is a
  signatory and the catalogue carries the dates); no new authority.
- [x] CNSA: check whether the NSA CSA of 2026-12-01 changes any `cnsa:` posture (needs the PDF).

### 3.6 Step 5: Validator and Tests

- [ ] Tests asserting NIST verdicts (`InstanceValidation*Test`, `CompositeValidationTest`, analyser tests,
  `MainTest`) updated to the new postures; no assertion is dropped.
- [ ] `DocumentedExamplesTest`: README and demo examples re-run and corrected (P-256 certificate and CMS examples,
  `--authority nist` demo lines).
- [ ] If step 2 adds fields: loader, model classes and message texts in `ae-pattern-validator`, plus tests for them.
- [x] Fix `scripts/generate_status_tables.py` curve resolution first (open sync-audit item), so that the status rows
  can be regenerated wholesale instead of row by row.

### 3.7 Step 6: Guards

- [x] **D6, catalogue snapshot.** `.downloads/` is excluded from git, so a check cannot rely on it. Recommendation:
  commit `crypto-status.json` and its schema under a `sources/nist/` folder (US Government work) with the retrieval
  date, and let the check skip with a warning when the snapshot is absent.
- [x] New check: every `nist:` posture that maps to a catalogue record equals the catalogue's new-protection status
  for the current date (the round-trip script of step 1 as a permanent check).
- [x] New check: no document or YAML cites "IR 8547 IPD" or a 2035 NIST horizon outside historical records (extends
  check 21).
- [x] `reference_currency_sources`: add the transitions page and the catalogue to the currency sweep; a new dataset
  version triggers this plan's steps 3 to 6 again.

### 3.8 Step 7: Documents

Generated (regenerate, then review the diff):

- [x] `cryptographic-algorithm-status.md`, `cryptographic-protocol-status.md`, `cryptographic-status.md`.
- [x] `cryptographic-authority-inconsistencies.md`: all divergence tables; NIST becomes stricter than BSI on P-256,
  Ed25519 and RSA horizons, so the pattern assignment (A to D) needs a review, possibly a new pattern.
- [x] `management/validator-test-report.md`.

By hand:

- [x] `cryptographic-governance.md`: NIST section, PQC migration timeline, a section on the joint statements and
  EO 14412.
- [x] `cryptographic-glossary.md` (legacy use, acceptable, the 2035 mentions), `cryptographic-parameters.md`,
  `cryptographic-algorithms.md` (17 citations), `cryptographic-tls-cipher-suites.md`, `random-number-generators.md`,
  root `README.md`.
- [x] `management/content-update-plan.md`: phase 2 entry for this revision.
- [x] `inventory/`: review whether the BOM curation notes reference the superseded horizons.

### 3.9 Step 8: Verification and Hand-over

- [x] No-information-loss diff of all `nist:` blocks against the baseline of step 0: every removed value reappears in
  a `note` or is listed here with a reason.
- [x] `scripts/check.sh --tests` green; result and counts recorded in section 4.
- [ ] Hand-over for commit: submodule first, then the outer repository.

## 4. Progress

### 4.1 Step 1 Results: Schema Analysis (2027-01-01)

Inputs: `crypto-status.json` (dataset 0.1.0) against the registry at submodule commit `d6813ac` plus the uncommitted
step-5 changes. Tools and raw outputs are in `.scratch/nist-crypto-status/` (`tools/field_paths.py`,
`tools/map_records.py`, `tools/iana_values.py`, `tools/uses_analysis.py`, `tools/validate_cdx_names.sh`).

**Answer in short: no, not yet.** The registry captures the records, names and OIDs almost completely, but seven
kinds of information the catalogue carries have no structured place in the model today. They are listed in 4.1.5 and
each has a proposed extension in 4.1.6. The round-trip proof (derive the catalogue rows from the registry) can only
run after those extensions exist and the postures are revised; it is therefore moved to step 6 as the permanent check.

#### 4.1.1 Catalogue Inventory

- 78 records in 24 families and 13 functions; 203 status rows carrying 287 phases (139 rows with one phase, 44 with
  two, 20 with three); 18 uses; 14 parameters (65 named values, 5 measured parameters); 93 typed conditions; 269
  citations with locator and verbatim quote, all to SP 800-131A Rev 3; 37 sources.
- Identifiers: 107 OIDs on records plus 15 curve OIDs, 174 IANA code points in 8 registries, 135 CycloneDX names.
- Declared in the schema but empty in this dataset: protocol records, components and component roles.

#### 4.1.2 Record Coverage

70 of 78 records map to a registry entry by name or OID. Without an entry or with a partial one:

| Catalogue record | Registry state |
|:---|:---|
| `ff3` | only `AES-FF3-1`; FF3 itself has no entry |
| `hss` | no entry and no `LMS` value; `HSS` is an unknown family |
| `rsa-kas` (KAS1, KAS2) | no entry |
| `key-encryption` (unauthenticated key encryption with SP 800-38A modes) | no entry |
| `aes-key-wrap-encrypt-and-authenticate` | no entry |
| `entropy-source` (SP 800-90B), `rbg-construction` (SP 800-90C: RBG1, RBG2, RBG3, RBGC) | no entry |
| `ffc-ka-nonconforming`, `ecc-ka-nonconforming` | no entry; a scope statement, candidates for a rule on `FFDH` / `ECDH` / `MQV` |
| `cbc-cs1`, `cbc-cs2`, `cbc-cs3` | `AES-128-CBC-CS1` fails with `EXTRA_SEGMENT`; the mode values are missing |
| `ffmqv` | only `cdx:FFMQV`; `MQV` is curve-typed |
| `tdea-tkw` | present as `3DES-TKW` |

Pattern gaps seen while validating the catalogue's 132 distinct CycloneDX names (86 OK, 24 warnings, 22 errors):
`SHA-512/224`, `SHA-512/256` and `HMAC-SHA-512/256` are rejected in the slash spelling (`SHA-512-224` validates);
`HKDF-SHA-1`, `CMAC-3DES`, `FFDH-modp2048` and the KDF names that carry PRF plus hash (`SP800_108_CounterKDF-HMAC-SHA-1`,
`SP800_56C_OneStep-HMAC-SHA-256`, `SP800_56C_TwoStep_CounterKDF-…`) have no matching vocabulary; `ECMQV-P-256` is not
parameterised on `cdx:ECMQV`. Six catalogue names are range labels (`ECDH-K-233 … ECDH-B-571`), not patterns.

#### 4.1.3 Identifier Coverage

| Identifier kind | Catalogue | In the registry | Missing |
|:---|---:|---:|:---|
| OID | 122 | 117 | `1.2.840.113549.2.12` and `.13` (hmacWithSHA512-224 / -256), `1.2.840.10046.2.1` (dhpublicnumber), `1.3.6.1.5.5.7.6.34` (id-alg-xmss-hashsig) |
| IANA TLS supported group | 23 | 11 | 12 legacy curves (secp192r1, secp224r1, sect163 to sect571) |
| IANA TLS signature scheme | 29 | 17 | 12 SLH-DSA schemes (`0x0911` to `0x091c`) |
| IANA IKEv2 key exchange | 19 | 16 (number in the entry id only) | ML-KEM 35, 36, 37 |
| IANA IKEv2 encryption, integrity, PRF | 26 | entries exist for part of them, no code point recorded | all 26 as identity |
| IANA COSE algorithms | 46 | 0 | all; the registry has no COSE overlay |
| IANA JOSE algorithms | 31 | 0 | all; the registry has no JOSE overlay |

The IKE groups 22, 23 and 24 named by the joint statement exist as `ipsec-dh:group22` to `group24`.

#### 4.1.4 Test of Decision D2 (one NIST Status)

Rule tested: the processing status equals the new-protection status with "disallowed" read as "legacy use".

- 134 pairs of a new-protection use and its processing use: **119 follow the rule, 15 do not.**
- Not derivable, group 1 — the 112-bit hashes (SHA-224, SHA-512/224, SHA3-224, SHA-1 outside signatures, HMAC with
  them): new protection is *deprecated* through 2030, processing is *acceptable* through 2030.
- Not derivable, group 2 — never approved, so no legacy use: HMAC, SP 800-108, SP 800-56C and PBKDF with
  Ascon-Hash256, KMAC with key strength below 112 bits: processing is *disallowed*, not legacy use.
- Not derivable, group 3 — AES with a separate authentication method as key wrap: wrap deprecated, unwrap acceptable.
- One record has two new-protection statuses: SHA-1 is disallowed for signing and deprecated (through 2030) for other
  uses. The registry already expresses this through context: the `hashAlgorithm` value `SHA-1` on the signature
  entries against the `variant` value `1` on `SHA`.
- One use outside the pairs: AES-ECB "other uses permitted by NIST standards or guidance" is acceptable.

Consequence: D2 holds for the status. The legacy rule cannot be a fixed sentence; for the 15 pairs and the ECB case the
note has to state the processing timeline explicitly, or it is recorded structurally (E2).

#### 4.1.5 Mapping of the NIST Schema onto the Registry Model

| NIST concept | Registry today | Classification |
|:---|:---|:---|
| Record identity, names, aliases, value names | `id`, `prefix`, `aliases`, parameter values, curve entries and redirects | captured (gaps of 4.1.2 are content, not model) |
| OIDs fixing parameter values or naming other records | `oid`, `oidMap`, value `oid` / `oids`, implicit parameters | captured |
| CycloneDX names | the pattern language itself | captured |
| Status term and definition | ten statuses; acceptable, deprecated, disallowed map directly | captured; legacy use per D2 |
| Status scoped by one named parameter value (curve, hash, block cipher, parameter set) | value-level and curve-level `authorities` | captured |
| Status per use | one status per authority block | **free text only** (E2) |
| Timeline of dated phases | one `status` plus `until` (year) | **gap** (E1, decided as D5) |
| Status scoped by a range of a measured parameter (modulus ≥ 2048, p, key strength, domain size) | enumerated values only (RSA: 1024 to 4096); key strength and domain size are no pattern parameters | **gap** (E3) |
| Status scoped by two parameters together (hash × key strength, PRF × hash, auxiliary function × hash, domain parameters × p) | value-level postures are per single parameter; only the curve-typed inline values combine algorithm and curve | **gap** (E3) |
| Typed conditions (usage limit, conformance, recommendation, legacy provenance, note) with citation | `condition`, `requires`, `note` as strings | **free text only** (E4) |
| Citation: source id, section, table, printed page, verbatim quote | `source` string | **free text only** (E5) |
| Source register: designation, title, maturity, published, DOI, URL, supersedes | none; documents cited by string | **gap** (E5) |
| IANA code points per registry on algorithms and values | `registries.iana` on TLS composites only | **gap** (E6) |
| Security strength and post-quantum category per record and value; strength tables | prose in remarks and descriptions | **gap** (E7) |
| `quantum_vulnerable` | implied by category and lifecycle, not stated | **gap** (E7) |
| `specified_in`, `related` | `remarks` | **free text only** (E5 covers it) |
| Catalogue record id and dataset version | none | **gap** (E8) |
| Protocol records and components | composite entries with `components` | captured (nothing to map in dataset 0.1.0) |

Richer in the registry than in the catalogue, and to be kept: seven further authorities, `basis`, IETF `level`, BSI
`useUpTo` and `requires`, `lifecycle`, `category`, TCG identity, pattern canonicity, composites for seven protocols,
and all algorithms outside NIST's scope.

#### 4.1.6 Proposed Model Extensions (Decision D8)

All extensions are optional fields; existing entries stay valid and the validator keeps reading `status` and `until`.

| # | Extension | Shape | Covers |
|:---|:---|:---|:---|
| E1 | `phases` on an authority block | list of `{ status, from, until }` with ISO dates; `status` / `until` repeat the phase in force | timelines (D5) |
| E2 | `processing` on an authority block | same shape as the block's status part (`status`, `until`, `phases`, `condition`), recorded only where the D2 rule does not hold; the note keeps the wording | the 15 exceptions and ECB "other use" of 4.1.4, so that the round trip is exact |
| E3 | `rules` on an entry-level authority block | list of `{ when: { <parameter>: value, list or { gte, lt } … }, status, until, phases, … }`; `when` may name pattern parameters and declared non-pattern properties (key strength, domain size, domain parameters) | ranges and parameter combinations |
| E4 | `conditions` on an authority block | list of `{ type, text, source }` with the five NIST types; the existing `condition` string stays for `conditional` | typed conditions |
| E5 | Source register `cr-sources.yaml` and structured citation | register: `id`, designation, title, maturity, published, DOI, URL, supersedes; authority block: `citation: { source, section, table, page, quote }` next to the free-text `source` | citations, `specified_in`, `related` |
| E6 | `registries.iana` on algorithm entries and parameter values | list of `{ registry, value, name }` for COSE, JOSE, IKEv2; code points on the IPsec composites | IANA identity |
| E7 | `securityStrength`, `securityCategory`, `quantumVulnerable` | entry and parameter-value level | strength data |
| E8 | `registries.nist` | `{ record, dataset }` on the entry that corresponds to a catalogue record | provenance and the permanent check |

Recommendation: adopt E1, E3, E5 (register plus citation) and E8 now, because the registry revision of step 3 cannot
be done without them; adopt E2 and E4 with them, since they are small and make the round trip exact; schedule E6 and
E7 as a separate tranche after the postures are revised, as they add identity and strength data without changing any
posture.

#### 4.1.7 Content Work that follows for Step 3

- New entries or values: FF3, HSS, KAS1 / KAS2, CBC-CS1 to CS3, finite-field MQV, entropy source and RBG
  constructions, the two key-wrap constructions; rules for non-conforming key agreement.
- Four missing OIDs; 12 TLS legacy groups, 12 SLH-DSA signature schemes, three IKEv2 ML-KEM key exchanges.
- Pattern vocabulary: slash spelling of SHA-512/t, HKDF and HMAC hash lists, PRF plus hash on the SP 800-108 and
  SP 800-56C entries, `modp` group names.

### 4.2 Step 2 Results: Model Extensions (2027-01-01)

All eight extensions are adopted (D8) and implemented as optional fields. No posture and no entry was changed; the
fields are not yet used by any entry.

| Extension | Field | Where defined and guarded |
|:---|:---|:---|
| E1 | `phases` | registry `README.md` "Extended Assessment and Identity Fields"; check 27 (shape, contiguity, and `status` / `until` equal to the phase in force on the day of the check) |
| E2 | `processing` (statuses plus `legacy-use`) | same |
| E3 | `rules` with `when`, and entry-level `properties` for non-pattern parameters | same; `when` may only name parameters or properties of the entry |
| E4 | `conditions` with the five NIST types | same |
| E5 | `citations` and the source register `sources.yaml` (37 sources, seeded from the catalogue, all fields kept) | same; every cited source must be in the register |
| E6 | `registries.iana.codePoints` | same; closed list of IANA registries |
| E7 | `securityStrength`, `securityCategory`, `quantumVulnerable` | same |
| E8 | `registries.nist` (`record`, `dataset`) | same; record ids and dataset version are verified against the snapshot |

- D6: the catalogue and its schema are committed as `sources/nist/crypto-status.json` and
  `sources/nist/crypto-status.schema.json`, with `sources/nist/README.md` (dataset 0.1.0, retrieved 2027-01-01).
- `scripts/validate_consistency.py`: check 27 "Extended assessment and identity model". It also rejects unknown
  fields in an authority block; the existing registry has none. A self-test (`selftest_check27.py` in
  `.scratch/nist-crypto-status/tools/`) confirms that a well-formed block passes and 19 malformed variants are
  reported, among them a block whose status is no longer the phase in force on 2028-01-01.
- Validator: no code change. The loader tolerates the nested structures because it reads `status`, `until` and the
  other string fields by name. Two tests added to `AlgorithmRegistryTest` (extended fields load and validate;
  `sources.yaml` is not picked up as an entry file). Suite: 1473 tests, 0 failures; `scripts/check.sh --tests` green.
- Rules are data for documentation and checks; the validator does not evaluate them yet. Evaluation (a pattern such
  as `RSASSA-PSS-7680` taking its status from a range rule) is a candidate for step 5.

Settled with the extensions:

- Use-dependent records: expressed by `processing` (E2).
- Hybrid and dual-signature allowance: recorded as a `conditions` entry of type `note` on the block concerned, as
  the catalogue does.

Superseded by D9 (section 4.4):

- Status mapping of "acceptable". The catalogue has one term; the registry distinguishes `approved` and
  `recommended`, and many entries carry `nist: recommended` today (AES, SHA-2, ECDSA, RSASSA-PSS). Recommendation:
  keep `recommended` where it is recorded and NIST still says acceptable (no information loss), use `approved` for
  new blocks, and `recommended` for the two defaults NIST names (ML-KEM-768, ML-DSA-65). `transitional` is no longer
  used for NIST postures; a dated end is expressed by `phases`.

### 4.3 NSA Advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, December 2026, Ver 1.0)

Read on 2027-01-01 from `.downloads/CSA_Immediate_Actions_Push_Toward_PQC.pdf`.

- No change to CNSA postures: the appendix restates CNSA 2.0 (CNSS Policy 15, March 2025: AES-256, ML-KEM-1024,
  ML-DSA-87, SHA-384 / SHA-512; LMS / XMSS for firmware and software signing, LMS SHA-256/192 recommended; SHA3-384 /
  SHA3-512 for internal hardware functionality only) and CNSA 1.0 (October 2016: AES-256, ECDH and ECDSA on P-384,
  SHA-384, DH and RSA with at least 3072 bits).
- Names as not approved in CNSA 2.0 or 1.0: DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA,
  deprecated Diffie-Hellman groups, pairing-based cryptography. To check in step 4: the registry's `cnsa:` blocks for
  EdDSA, P-521 and the pairing curves.
- Protocol guidance to record in the governance document: TLS 1.3 with PQC where available; hybrid key exchange per
  RFC 10024; removal of weaker curves and of IKE groups 22 to 24; TLS 1.2 only with CNSA 1.0; roots of trust on
  RSA 3072 or P-384; CNSA 1.0 as an interim step.
- Referenced and not in `.downloads/`: CNSA 2.0 FAQ v2.2 (October 2026), RFC 10024, draft-becker-cnsa2-tls-profile.

### 4.4 Extension E9: Authority Terms (2027-01-01)

Decision D9 replaces the hand-picked mapping of NIST's "acceptable": the registry records what the authority said
and derives what it means.

- `term` on an authority block, on each phase, in `processing` and in rules: the authority's own word.
- Authority register `authorities.yaml` in the registry folder: all eight authority ids; for NIST the four terms
  with their definitions verbatim from the catalogue and their mapping: acceptable → `approved`, deprecated →
  `deprecated`, disallowed → `disallowed`, legacy-use → `disallowed` for new protection and `conditional` for
  processing. The special status `legacy-use` introduced with E2 is removed again.
- Check 27: a `term` must be in the authority's vocabulary, `status` must be the status the term maps to, the
  block's term must be the term of the phase in force, and every authority id used in the registry must be
  declared in the register. Self-test `selftest_e9.py` (ten cases) passes.
- The mapping of legacy-use to `conditional` for processing is my choice and open to review: NIST allows legacy use
  only for information protected while the algorithm was acceptable or deprecated, which is the registry's
  meaning of `conditional`.

Consequences for step 3:

- The 203 `nist: recommended` blocks become `approved` with `term: acceptable` wherever the catalogue says
  acceptable. The former value is kept in the `note`; where NIST states a real preference (the defaults
  ML-KEM-768 and ML-DSA-65), it becomes a `conditions` entry of type `recommendation`.
- `transitional` is no longer used for NIST postures; a dated end is expressed by `phases`.
- NIST blocks with `non-approved` (128), `conditional` (45) and `broken` (30) are not NIST transition terms. They
  stay without `term` as registry judgments and keep their `basis`; each is reviewed in step 3.
- The divergence tables will shift where the tier of recommended and approved differs.

Later tranche: term vocabularies of BSI (218 `recommended`, 34 `approved` blocks), CNSA, IANA and TCG from their
source documents.

### 4.5 Step 3 Progress: Registry Revision (2027-01-01)

Decisions of 2027-01-01 taken during this step:

| # | Decision |
|---|----------|
| D11 | A block that read `approved` or `recommended` for NIST without a catalogue record becomes `non-approved` with `basis: scope` |
| D12 | The superseded block is kept verbatim in a new field `previous` (plus `recordedUntil`), not in `note`, because the validator prints the note |
| D13 | The NIST curves in `cr-ecc-curves.yaml` take their posture from the ECDSA record (EdDSA for the Edwards curves) |

Method: `.scratch/nist-crypto-status/tools/revise.py` rewrites the `nist:` blocks of one registry file from the
catalogue snapshot. A mapping module per file names, for each registry location, the catalogue record and the
parameter scope, and the locations that are kept as recorded. The tool edits only the character spans of the
affected blocks and then verifies two things: every block equals the block derived from the catalogue, and nothing
else in the file changed. The pristine files are kept in `.scratch/nist-crypto-status/orig/`, the baseline of all
1432 NIST blocks in `baseline-nist.jsonl`.

What a revised block carries: `term` and derived `status`, `until`, the dated `phases`, `processing` with its own
phases, the catalogue's `conditions` and `citations`, and on entries with parameter-dependent status `rules` for
every scope the catalogue distinguishes (the entry's own status is that of the most permissive scope). Entries also
get `registries.nist`, `quantumVulnerable` and, where the catalogue has it, `securityStrength`. The `note` states
the schedule in NIST's words; `previous` holds the former block wherever it differed.

| File | From the catalogue | Set to `non-approved` | Kept as recorded (review) |
|------|--------------------|-----------------------|---------------------------|
| `cr-asymmetric.yaml` | 104 | 104 | implicit `padding` of RSAES-OAEP and RSASSA-PSS, LMOTS |
| `cr-hash-functions.yaml` | 24 | 57 | TupleHashXOF128/256, ParallelHashXOF128/256 |
| `cr-macs.yaml` | 19 | 8 | KMACXOF128/256 |
| `cr-pqc.yaml` | 17 | 88 | HashML-DSA, HashSLH-DSA, implicit `hashMode`, ML-DSA `signingMode` |
| `cr-symmetric-ciphers.yaml` | 34 | 111 | AES-FF3-1, implicit `fpeMode` of AES-FF1 |
| `cr-kdfs.yaml` | 24 | 18 | SP 800-108 modes, ANSI X9.42/X9.63 KDF, TLS 1.2 PRF, TLS 1.3 HKDF, IKEv2 PRF, SSH KDF, MGF1, PBES2 |
| `cr-rngs.yaml` | 20 | 14 | CTR_DRBG `option=noDF` |
| `cr-ecc-curves.yaml` | 17 | 0 | Curve25519, Curve448 |
| `cr-cdx.yaml` | 4 | not applied | all other blocks |
| `cr-ipsec.yaml`, `cr-ssh.yaml`, `cr-kerberos.yaml`, `cr-spdm.yaml` | 6 | not applied | all other blocks |

State: 269 NIST blocks carry a term, 528 are `non-approved`, no block uses `transitional` any more.
`scripts/check.sh --tests` is green (1473 tests, 27 checks, autogen up to date).

Visible changes of posture:

- Deprecated now and disallowed from 2028: Ed25519, P-224, P-256, the 233/283-bit binary curves.
- DSA is disallowed for signing at every key length.
- RSASSA-PKCS1-v1_5 with at least 2048 bits is acceptable through 2028 (was deprecated).
- HMAC, the KDFs and the DRBGs with SHA-1 or SHA-224 are deprecated through 2030.
- AES-ECB encryption is disallowed with legacy use for decryption; TDEA likewise.
- Everything NIST does not list now warns as non-approved in the validator: ChaCha20, Camellia, BLAKE2/3, bcrypt,
  scrypt, Argon2, X25519 and X448 under ECDH, HPKE, HQC, FrodoKEM, FN-DSA, the composite ML-DSA entries, and so on.

Adjusted to the new output: two tests in `InstanceValidationAsymmetricTest` and six documented CLI examples in
`ae-pattern-validator/README.md`.

Open in step 3:

- Protocol files (`cr-tls.yaml`, `cr-ssh.yaml`, `cr-ipsec.yaml`, `cr-kerberos.yaml`, `cr-dnssec.yaml`,
  `cr-spdm.yaml`): only the six blocks that used `transitional` were mapped. The other 211 blocks still carry
  their former posture, and many contradict the schedule (DSS cipher suites `approved`, `ssh-ed25519` `approved`,
  DNSSEC `ECDSAP256SHA256` `approved`). Proposal: derive each identifier's posture from its components (key
  exchange, authentication, cipher, hash) as the worst of the component statuses, with the assumed key sizes named
  in the note.
- `cr-cdx.yaml` and `cr-spdx.yaml`: 156 blocks read `approved` without a term. They are aliases of canonical
  entries (`spdx:shs` is SHA), formats (`spdx:X509`, `spdx:pkcs7`) or non-NIST algorithms. Proposal: an alias takes
  the block of its canonical entry; formats lose the NIST block; the rest becomes `non-approved`.
- The "kept as recorded" column above: each needs a source check (SP 800-185, SP 800-208, SP 800-135, FIPS 204/205).
- AES-FF3-1 reads `approved`, while the catalogue has only FF3 (disallowed).
- `krb:pkinit-rsa-2048` is assessed as an RSA signature; PKINIT key delivery by PKCS #1 v1.5 encryption would be
  disallowed.
- Missing entries from section 4.1 (FF3, HSS, KAS1/KAS2, CBC-CS1..3, finite-field MQV, RBG constructions) and the
  missing OIDs and IANA code points are not added yet.
- The no-dash alias entries (`SHA256`, …) and `GMAC` have no NIST block at entry level; none was added.

### 4.6 Step 3 Progress: Protocol Identifiers and Aliases (2027-01-01)

This section supersedes the first two "Open in step 3" items of section 4.5 and its figures for the protocol and
alias files.

Decisions of 2027-01-01:

| # | Decision |
|---|----------|
| D14 | A protocol identifier takes the worst status of its `components` at each point in time; where it fixes no key size or curve, the most permissive choice is assumed and the note says so |
| D15 | An alias entry takes the block of its canonical pattern (`preferredPattern`); formats and frameworks keep a block without status; an alias whose canonical entry has no NIST status becomes `non-approved` |
| D16 | AES-FF3-1 and `krb:pkinit-rsa-2048` stay as they are and are kept as records for a later revision |

Method: `.scratch/nist-crypto-status/tools/derive.py` resolves each component (or canonical pattern) against the
revised primitive entries, including parameter values, curve entries and the `rules` of an entry for bare key
sizes, and writes the blocks that `revise.py` then applies and verifies. Derived blocks carry `basis: rule`, the
`source` "NIST transition schedule of 2026-12-30, applied to the components", a note naming the components and the
deciding one, `phases`, and `previous`. They have no `processing` and no citations of their own.

| File | Blocks with a term | Other |
|------|--------------------|-------|
| `cr-tls.yaml` | 60 | none |
| `cr-ssh.yaml` | 34 | 4 `non-approved`, 5 `disallowed` or `broken` |
| `cr-ipsec.yaml` | 30 | 3 `non-approved`, 2 `broken`, 1 kept |
| `cr-kerberos.yaml` | 11 | 3 `broken` |
| `cr-dnssec.yaml` | 15 | 2 `broken`, 1 kept |
| `cr-spdm.yaml` | 44 | 1 `non-approved` |
| `cr-cdx.yaml` | 70 | 16 `non-approved`, 26 kept |
| `cr-spdx.yaml` | 36 | 13 `non-approved`, 5 without status (formats), 14 kept |

State of all 1432 NIST blocks: 559 carry a term, 565 are `non-approved`, 81 still read `approved` and 12
`recommended` without a term. `scripts/check.sh --tests` is green (1473 tests, 27 checks, autogen up to date).

Set by hand, because the component list does not carry the deciding fact:

- `ipsec-dh:group23` and `ipsec-dh:group24`: RFC 5114 groups with FIPS 186-type domain parameters, disallowed.
- `diffie-hellman-group14-sha1` and `diffie-hellman-group-exchange-sha1`: the SHA-1 exchange hash is signed, so
  the status is that of SHA-1 for signatures (disallowed).
- `krb:pkinit-rsa-2048`: the component `RSA-2048` names no scheme (D16).

Kept as recorded:

- `ipsec-auth:aes-xcbc-96` (`conditional`): its component list names `AES-CMAC`, but the algorithm is AES-XCBC.
- `dnssec-tsig:gss-tsig` (`approved`): the component `GSS-API` is not an algorithm.
- Alias values that have no counterpart with a NIST block on the canonical entry (the "kept" blocks of
  `cr-cdx.yaml` and `cr-spdx.yaml` in the table above), and `cdx:TLS1-PRF`.

For review:

- Statuses that became more permissive than recorded before are listed by
  `.scratch/nist-crypto-status/tools/loosened.py`: 25 blocks, among them `ipsec-esp:aes-*-cbc` and `aes256-cbc`
  (were `conditional`), the SPDM RSASSA and P-256/P-521 identifiers, and HMAC-SHA-1 identifiers (deprecated through
  2030 instead of disallowed).
- Component tokens without a registry value were ignored (`v1_5` in `RSASSA-PKCS1-v1_5-*`, `CBC` after `3DES` and
  `DES`); none changes a result.
- The 81 `approved` and 12 `recommended` blocks left are the "kept as recorded" sets of sections 4.5 and 4.6.

### 4.7 Step 3 Progress: Missing Entries, OIDs and IANA Code Points (2027-01-01)

Closes the content list of section 4.1.7 except the pattern vocabulary. Coverage of the catalogue, measured by
`.scratch/nist-crypto-status/tools/coverage.py`: 78 of 78 records linked through `registries.nist`, 113 of 113
distinct OIDs present, 173 of 173 distinct IANA code points recorded. `scripts/check.sh --tests` is green (1483
tests, 27 checks, autogen up to date). The registry now has 949 entries (579 algorithms, 370 composites) and 755
OIDs.

New entries (nine) and values (three), each with the catalogue's NIST block:

| Added | Where | Catalogue record |
|-------|-------|------------------|
| `AES-FF3` | `cr-symmetric-ciphers.yaml` | `ff3` (disallowed, legacy use for decryption) |
| AES `mode` values `CBC-CS1`, `CBC-CS2`, `CBC-CS3` | `cr-symmetric-ciphers.yaml` | `cbc-cs1` to `cbc-cs3` |
| `HSS` | `cr-asymmetric.yaml` | `hss` |
| `KAS1`, `KAS2` | `cr-asymmetric.yaml` | `rsa-kas`, with `rules` by modulus length |
| `RBG1`, `RBG2`, `RBG3`, `RBGC` | `cr-rngs.yaml` | `rbg-construction` |
| `SP800-90B` | `cr-rngs.yaml` | `entropy-source` |

Catalogue records that are scope statements without a pattern are recorded as additional `rules` on the entries
they qualify, scoped by a declared property, and the entry's `registries.nist.record` lists both records:

| Record | On | Rule scope |
|--------|----|------------|
| `ffc-ka-nonconforming` | `FFDH` | `conformance: not-conforming-to-sp800-56a` |
| `ecc-ka-nonconforming` | `ECDH`, `MQV` | `conformance: not-conforming-to-sp800-56a` |
| `key-encryption` | `AES`, `3DES` | `usage: key-encryption-without-authentication` |
| `aes-key-wrap-encrypt-and-authenticate` | `AES` | `usage: key-wrap-with-separate-authentication` |

`ffmqv` is linked on `cdx:FFMQV`; the canonical `MQV` entry is curve-typed and has no group parameter. `GMAC` got
an entry-level NIST block. Parameter values that are catalogue records of their own (the SHA and SHA-3 variants and
the AES modes) carry `registries.nist` on the value.

OIDs added: `1.2.840.113549.2.12` and `.13` (hmacWithSHA512-224 / -256) in the `oidMap` of `HMAC`,
`1.2.840.10046.2.1` (dhpublicnumber) in a new `oidMap` of `FFDH`, `1.3.6.1.5.5.7.6.34` (id-alg-xmss-hashsig) in a
new `oidMap` of `XMSS`. The HSS OID stays on `LMS`.

IANA code points: all 174 catalogue items are recorded as `registries.iana.codePoints` on 22 entries (COSE, JOSE,
TLS supported groups and signature schemes, IKEv2 key exchange, encryption, integrity and PRF). Each carries the
registry, the value, IANA's name and, where the catalogue scopes it, the registry pattern it denotes; every pattern
was validated with the CLI. The eleven IKEv2 MODP key-exchange code points got their pattern with the `modp` group
names of section 4.8.

Tooling: `add_entries.py` builds `base/` from the pristine `orig/` files, `codepoints.py` writes the code points,
`rebuild_all.sh` reruns the whole revision from the pristine files. Check 11 no longer demands a composite
`subType` for an entry whose `registries.iana` holds only `codePoints`. Ten instance tests were added for the new
entries and values.

For review:

- The ids `RBG1`, `RBG2`, `RBG3`, `RBGC` and `SP800-90B` are document designations chosen as patterns; the
  category of `SP800-90B` (`rng/os-entropy`) is the nearest value of the vocabulary.
- The property names `conformance` and `usage` and their values are registry wording.
- `AES-FF3` and the other new entries have no BSI or CNSA block.
- The pattern vocabulary of section 4.1.7 is done in section 4.8.

### 4.8 Step 3 Progress: Pattern Vocabulary (2027-01-01)

Closes the pattern vocabulary item of section 4.1.7. Of the 132 CycloneDX names of the catalogue, 128 now validate
(before: 111). `scripts/check.sh --tests` is green (1496 tests, 27 checks, autogen up to date). All 174 IANA code
points now carry a validated pattern.

| Gap | Change |
|-----|--------|
| `SHA-512/224`, `SHA-512/256` | `SHA` `variant` values `512/224`, `512/256` beside `512-224`, `512-256` |
| HMAC with the truncated variants | `HMAC` `hashAlgorithm` values `SHA-512/224`, `SHA-512/256` |
| `HKDF-SHA-1` and further hashes | `HKDF` and `PBKDF2` `hashAlgorithm` take all eleven catalogue hashes |
| `SP800_108_CounterKDF-HMAC-SHA-256`, `…-CMAC-AES` | `prf` of `SP800-108` is `compound`: `HMAC-<hash>`, `CMAC-AES`, `CMAC-3DES` beside `HMAC`, `CMAC`, `KMAC` |
| `SP800_56C_OneStep-HMAC-SHA-256`, `SP800_56C_TwoStep_CounterKDF-CMAC-AES` | `hashAlgorithm` of `SP800-56C` also takes `HMAC-<hash>`, `KMAC128`, `KMAC256`, `CMAC-AES` and the missing hashes |
| the same names on the CycloneDX aliases | the seven `cdx:SP800_108_*` and `cdx:SP800_56C_*` entries take the same values (100 values, blocks derived from the canonical values) |
| `CMAC-3DES` | `cdx:CMAC` has a `blockCipher` parameter (`AES`, `3DES`) before `keyLength` |
| `ECMQV-P-256` | `cdx:ECMQV` has the `ellipticCurve` parameter of `MQV` |
| `RSA-PKCS1-1.5` | alias `RSA-PKCS1-1.5` on `RSAES-PKCS1` |
| IKEv2 MODP groups | `FFDH` `group` values `modp768` to `modp8192` (RFC 2409, RFC 3526) and `modp1024s160`, `modp2048s224`, `modp2048s256` (RFC 5114) |

Each new value carries the NIST block of its catalogue scope: for example `FFDH-modp1024` and the RFC 5114 groups
are disallowed, `HKDF-SHA-1` is deprecated, `SP800-108-Counter-CMAC-3DES` is disallowed. Thirteen instance tests
were added. Tooling: `add_vocabulary.py` extends `base/` after `add_entries.py`; `rebuild_all.sh` runs both.

Not valid, on purpose:

- `ECDH-K-233 … ECDH-B-571`, `ECMQV-K-233 … ECMQV-B-571`, `ECDSA-K-233 … ECDSA-B-571` are range abbreviations of
  the catalogue, not names.
- `ECMQV-P-192`: `MQV` has a closed curve list (P-224 to P-521, `registry-design-v2.md`), pinned by the test
  `mqvOutsideSp80056aSet_isIncompatible`. The catalogue assesses MQV on all fifteen NIST curves, P-192 and the K and
  B curves included. Widening the list is a design decision and was not made.

For review:

- The slash values of `SHA` carry no OID; the OID stays on the dash spelling, because one OID on two values is not
  modelled.
- `hashAlgorithm` of `SP800-56C` now also holds HMAC, KMAC and CMAC values, so its name is narrower than its
  content. A rename to the catalogue's term (auxiliary function) would change the pattern templates.
- `RSA-PKCS1-1.5` is the CycloneDX name of both the encryption and the signature scheme; the alias resolves it to
  `RSAES-PKCS1`, as `RSA-PKCS1` did before.
- The group names `modp1024s160`, `modp2048s224` and `modp2048s256` follow the strongSwan spelling, because a value
  cannot contain a dash.

### 4.9 Step 4 Results: Joint Statement Items and CNSA Check (2027-01-01)

`scripts/check.sh --tests` is green (1496 tests, 27 checks, autogen up to date).

#### 4.9.1 Joint Statement

Recorded as decided in D7, in structured form: a `conditions` item of type `recommendation` on the `nist:` block,
with a citation of the new source `usg-joint-statement-2026-12-30` (38 sources now) that quotes the statement's list
item. No status changes; the validator output is unchanged. Tool: `joint_statement.py`, run by `rebuild_all.sh`.

| Tier of the statement | Objects | Count |
|-----------------------|---------|-------|
| mitigate immediately: DSA | `DSA` | 1 |
| mitigate immediately: deprecated Diffie-Hellman groups | `ipsec-dh:group22` to `group24`; `FFDH` groups `modp1024s160`, `modp2048s224`, `modp2048s256` | 6 |
| mitigate immediately: pairing-based cryptography | the 31 `curve/pairing` entries; `BLS` and its three curve values; `SM9` | 36 |
| transition quickly: prime-field curves other than P-384 and P-521 | see below | 57 |

The quick-transition condition is recorded where NIST still allows the curve in some form: P-224 and P-256,
edwards25519 and edwards448 (`Ed25519`, `Ed448`, `Edwards25519`, `Edwards448`), `Curve25519`, `Curve448`, the
Brainpool curves from 224 bits and `secp256k1`, each on the curve entry and as a curve value of `ECDSA`, `ECDH`,
`ECIES`, `MQV`, `cdx:ECDHE` and `cdx:ECMQV`. The 117 prime-field curve objects that NIST does not allow at all
(`disallowed` or `non-approved`) carry no condition; the tier would add nothing to them.

Coverage of the first plan item: IKE groups 22 to 24 existed in `cr-ipsec.yaml`; the Diffie-Hellman parameter
vocabulary got them with section 4.8.

For review:

- `Ed448` and `Edwards448` carry the quick-transition condition although NIST treats them like P-384. This is the
  literal reading of "other than P-384 or P-521".
- "Deprecated Diffie-Hellman groups" is applied to the three groups the statement names. IKE groups 1, 2 and 5
  (below 2048 bits, disallowed by NIST) are not tagged.
- The protocol identifiers built on the tagged algorithms (DSA suites of TLS, `ssh-dss`, DNSSEC DSA) are not tagged;
  they inherit the status through their components.
- ECDAA (TCG, pairing-based) has no registry entry; it is a candidate under the coverage mandate.
- Five curve objects have no NIST status and got no condition: `W`, `E448`, and the redirects `secp192r1`,
  `secp224r1`, `secp256r1`.
- The joint statement of 2026-12-02 is still unread.

#### 4.9.2 CNSA Check

The NSA advisory (section 4.3) changes no `cnsa:` posture: its appendix restates CNSA 2.0 and CNSA 1.0. No registry
change was made. Findings for a later CNSA tranche:

- The advisory names DSA, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography as "not approved
  in CNSA 2.0 or CNSA 1.0". The registry records `DSA`, `EdDSA`, `Ed25519`, `Ed448`, `BLS`, `SM9` and `FFDH` with a
  status-less `cnsa: { note: "Not in CNSA 2.0" }`, and the 31 pairing curves with no `cnsa:` block. Whether these
  become `disallowed` is a convention question for all `cnsa:` blocks.
- The advisory's wording "elliptic curves other than P-384 or P-521" suggests P-521 is tolerated, while its CNSA 1.0
  table names P-384 only. The registry has P-521 as `disallowed` for `ECDSA` and `ECDH`. Not changed; the CNSA 2.0
  FAQ v2.2 (October 2026), which is not in `.downloads/`, would settle it.
- The notes on the P-384 values read "CNSA 2.0 permits ECDSA only with P-384". P-384 is a CNSA 1.0 algorithm; CNSA
  2.0 lists no elliptic-curve algorithm. The `FFDH` note "Not in CNSA 2.0" omits that CNSA 1.0 allows Diffie-Hellman
  from 3072 bits. Both are wording issues of the single `cnsa` authority that covers two suites.

### 4.10 Step 5 Leftover and Step 6 Results (2027-01-01)

`scripts/check.sh` is green with 29 checks; the registry and the Java code are unchanged since the test run of
section 4.9.

#### 4.10.1 Step 5 Leftover: `scripts/generate_status_tables.py`

- Curve-typed postures are resolved as the validator resolves them: the inline value of the algorithm entry first,
  otherwise the curve registry (curve entry, redirect target, or value of a curve family such as `P`). Before, a
  curve without an inline value fell back to the entry posture: `ECDH-secp256k1` read approved, it now reads
  conditional.
- A row that names several alternatives (`ECDH-[P-256\|P-521]`) is resolved over all of them, the most restrictive
  status is used, and `--check` lists the rows whose alternatives do not share one status. Three rows do, all for
  NIST: `ECDH-[P-256\|P-521]`, `ECDSA-[P-256\|P-521]-…` and `EdDSA-[Ed25519\|Ed448]`. Step 7 has to split them.
- `EdDSA-[Ed25519\|Ed448]` is resolved from the entries `Ed25519` and `Ed448`; `FFDH-[1024\|1536]` from the new
  `modp` group values.
- The status `non-approved` is rendered as `⊘ Not approved` and read back; a NIST block with a term shows its
  schedule in the cell and not the whole note.
- Not applied: `--check` reports 68 rows of `cryptographic-algorithm-status.md` that differ from the registry. That
  is the document revision of step 7, for which `--apply` can now be used wholesale.
- Still open in the tool: a value that carries only a note for an authority (for example `cnsa: { note: "Not in
  CNSA 2.0" }` on `ECDH` `Curve25519`) does not override the entry status, so such rows show the entry's CNSA
  posture.

#### 4.10.2 Step 6: Guards

- **Check 28, NIST postures against the status catalogue.** Every `nist:` block with a term, unless derived (basis
  `rule` or `scope`), must carry the timeline of a status row of the catalogue snapshot: the block and its rules for
  a new-protection use, `processing` for any use. An object with its own `registries.nist` link is compared with
  that record (85 blocks), otherwise with the record of its entry (208) or, for values that take the status of
  another record such as a hash function or curve, with any record (249). The check also requires that all 78
  records are linked and all 113 OIDs and 173 IANA code points are recorded. Without the snapshot it warns and
  passes.
- **Check 29, superseded NIST horizon.** No `nist:` block outside its `previous` record may name a 2035 horizon or
  the IR 8547 initial public draft. For the documents the check warns until step 7: six lines in
  `cryptographic-algorithm-status.md`, `cryptographic-parameters.md` and `cryptographic-protocol-status.md`. The
  management folder is exempt as the historical record. Step 7 turns the warning into a failure.
- `selftest_check28.py` (scratch tooling) breaks the registry in eight ways; both checks report each of them.
- The currency sweep (`reference_currency_sources` memory) now names the transitions page and the catalogue.

For review:

- The value-level comparison "against any record" proves that a timeline exists in the catalogue, not that it is
  the right one for the value. The exact scope is known only to the mapping modules in the scratch folder; keeping
  them in the repository would make the check exact.
- The header comment of `cr-ecc-curves.yaml` still mentions the IR 8547 transition; check 29 reads parsed YAML and
  does not see comments.

### 4.11 Step 7 Results: Documents (2027-01-01)

`scripts/check.sh --tests` and `scripts/check.sh` are green (29 checks, 1496 tests);
`scripts/generate_status_tables.py --check` reports no discrepancy between the registry and the status document.

#### 4.11.1 `cryptographic-algorithm-status.md`

- `generate_status_tables.py --apply` was run after a change to the generator: a cell that already states the
  registry status keeps its hand-written qualifier (`patch_authority_cell`); a NIST cell is rewritten when the
  record carries a schedule the cell does not show. Without that change the run would have dropped qualifiers
  such as "(FIPS 203)" and the CNSA wording.
- About 55 cells changed. NIST `recommended` no longer exists (42 cells now read approved); 18 cells read
  `⊘ Not approved` (Camellia, ChaCha20-Poly1305, GCM-SIV, BLAKE2b, BLAKE3, ECIES, X25519, X448, FN-DSA, Argon2id,
  scrypt, bcrypt, Fortuna, BCryptGenRandom, RDRAND, RDSEED); RSA, FFDH, P-384, P-521 and Ed448 rows carry the
  2028 / 2033 schedule; P-256 and Ed25519 rows read deprecated; SHA-1 and SHA-224 based rows carry 2030 / 2031.
- Three rows whose alternatives no longer share one status were split: `ECDH-P-256` / `ECDH-P-521`,
  `ECDSA-P-256-…` / `ECDSA-P-521-…`, `EdDSA-Ed25519` / `EdDSA-Ed448`. The CNSA cells of the P-256 and P-521 rows
  now state the registry value (disallowed, P-384 only) in place of the row-level "Until 2030 / 2035".
- By hand: sources header, authority table, legend (`⊘ Not approved`, note on NIST cells), the curve tables of
  section 5.1, the MODP and ffdhe group tables, and a note in section 14.2 that the strength-based 2030 horizon
  of SP 800-57 Rev 5 is superseded for public-key algorithms. The SP 800-57 tables themselves are kept as
  published.

#### 4.11.2 Other Documents

- `cryptographic-protocol-status.md`: section 4.7 rewritten from the IR 8547 draft timeline to the schedule of
  2026-12-30 (six algorithm classes, new protection and processing, hybrid rule, joint statement).
- `cryptographic-governance.md`: new subsection on the schedule, the joint statements and EO 14412.
- `cryptographic-glossary.md`: new entries Acceptable, Deprecated, Disallowed, Legacy Use (all NIST), NIST
  Cryptographic Algorithm Transitions, Non-approved, USG Joint Statement; CRQC, TDEA and NSM entries revised.
- `cryptographic-algorithms.md` (11 remarks), `cryptographic-parameters.md`, `random-number-generators.md`,
  `cryptographic-tls-cipher-suites.md`, root `README.md` (sources, document description), registry `README.md`
  (`transitional` is not used for NIST).
- `cryptographic-authority-inconsistencies.md`: tables regenerated (205 rows: 32 agree, 59 MAJOR, 9 MEDIUM, 105
  minor; patterns A 23, B 11, C 6, D 12, other 7). Pattern texts revised: A notes that NIST ends RSA / P-384 in
  2033, before some recorded CNSA years; D names the new schedule as a third cause; "other" names the P-256
  protocol rows. No new pattern was added.
- `cryptographic-status.md` is a redirect and `inventory/README.md` names no NIST horizon; both unchanged.
- `management/validator-test-report.md` was regenerated in step 6 and is current.
- Check 29 now fails for a document (outside `management/`) that names the IR 8547 draft or a NIST 2035 horizon;
  lines that report the supersession or the NSM-10 target year are exempt.

For review:

- A pattern "NIST stricter than the other Authorities" would take three rows out of "other"
  (`ecdh-sha2-nistp256`, `ipsec-dh:group19`, `dnssec:ECDSAP256SHA256`) and, if ranked before D, most of D. It
  changes `DIVERGENCE_PATTERNS` in `scripts/autogen_derived.py` and the document structure.
- CNSA cells of rows outside the CNSA suite still read "Until 2030 / 2035 (P-384 only; transitional)" for
  brainpool, X25519, X448, secp256k1 and P-192. They come from the registry (see the CNSA findings of section
  4.9) and are not part of this revision.
- Section 14 of the status document mixes the superseded SP 800-57 horizon (kept, marked) with the new schedule.
- The header comment of `cr-ecc-curves.yaml` still mentions the IR 8547 transition.

### 4.12 Step 8 Results: Verification (2027-01-01)

- **No-information-loss diff** (`infoloss.py`, scratch tooling): all 1432 NIST blocks of the baseline are still
  present at their location; none of their 2345 values is lost. 1234 values stand unchanged in the same field,
  1111 are kept under `previous`. The registry now holds 1611 NIST blocks (179 new locations). The baseline was
  rebuilt from the scratch copy `orig/` and is identical; the 16 files of `orig/` equal the committed registry
  (`cr-x509.yaml` carries no NIST block and was not changed).
- `scripts/check.sh --tests` green (1496 tests) and `scripts/check.sh` green (29 checks) on the final state, see
  section 4.11.
- Hand-over: nothing is committed. In `ae-pattern-validator` the files `authorities.yaml` and `sources.yaml` of
  the registry are untracked and belong to the commit; `.DS_Store` does not. In the outer repository `sources/`
  and this plan are untracked and belong to the commit.

### 4.13 Review Round after the Commit (2027-01-01)

`scripts/check.sh --tests` green (1509 tests), `scripts/check.sh` green (29 checks). Registry changes of this
round were made in place by `review_fixes.py` (scratch tooling, idempotent). The rebuild pipeline of sections 4.5
to 4.9 (`rebuild_all.sh`, from `orig/`) is retired: it would overwrite the committed registry.

#### 4.13.1 Corrections

- **LMS, XMSS, XMSSMT hash values (error of the revision).** `SHA-256` and `SHAKE256` had become `non-approved`,
  because the catalogue scopes these records by hash output length and not by hash name. SP 800-208 approves
  SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192. The values are acceptable again; `SHA-256/192` and
  `SHAKE256/192` are new values; `XMSS` with `SHA-512` stays `non-approved` with the SP 800-208 reason (§5,
  footnote 5); `SHAKE256` on XMSS notes that only the SP 800-208 parameter sets are meant. 13 tests added.
  `scope_downgrades.py` lists all values that went from an approving status to `non-approved`; among the entries
  linked to a catalogue record no other case was found.
- **Strengths and categories of the catalogue's parameter definitions** were not in the registry (only the 21
  record-level ones were). Added `securityStrength` / `securityCategory` to the curve values (`P`, `K`, `B`,
  `Edwards25519`, `Edwards448`), the RSA and DSA key lengths (SP 800-57 table of the catalogue), the ML-KEM,
  ML-DSA and SLH-DSA parameter sets, the LMS / XMSS hash values and the AES key lengths. ML-DSA-44 carries the
  note "category 1 with an RBG below 192 bits" (NIST IR 8547, Table 3, note 2).
- **AES-ECB, other uses.** The catalogue row "other uses permitted by NIST standards or guidance: acceptable" had
  been skipped (use `other-use`). It is a `note` condition on the ECB value now.
- **NIST IR 8547 final (October 2026) read.** It still names "deprecated after 2030, disallowed after 2035" and
  keeps the NSM-10 target; the catalogue refers to it for the security categories (33 related-document
  references) and refers ten times to an `IR 8547 Rev. 1` (Table 4), a source it lists without date or link. All 269
  status rows cite SP 800-131A Rev. 3. The documents now say that the draft and the final report of October 2026 are superseded.
  The security categories of its Tables 3, 5, 6 and 7 agree with the catalogue values now in the registry.
- Status document: the XMSS rows say that NIST approves the SP 800-208 parameter sets only.
- Header comment of `cr-ecc-curves.yaml` corrected.

#### 4.13.2 Items closed without Change

- `W`, `E448` and the redirects `secp192r1`, `secp224r1`, `secp256r1` never had an authority block; the first two
  are alternative representations, the redirects resolve through their targets.
- Named finite-field groups (`ffdhe…`, `modp…`) get no `securityStrength`: the catalogue gives a threshold table
  by prime length, SP 800-56A gives finer values per group; the status document keeps the SP 800-56A values.

#### 4.13.3 Timelines Page against the Catalogue

The page source of <https://csrc.nist.gov/projects/crypto-transitions/timelines> (`.downloads/`, data block built
2026-12-29) was distilled into [`nist-timelines-page-outline.md`](nist-timelines-page-outline.md) and compared
with `sources/nist/crypto-status.json` in [`nist-timelines-page-comparison.md`](nist-timelines-page-comparison.md)
(scratch tooling `timelines_extract.py`, `timelines_compare.py`).

- The page is a rendering of the catalogue: all 78 records, all 256 pairs of use and timeline with identical
  parameter scope, all 416 identifiers with their names, all source, "specified in" and status-definition texts
  agree. The period cells of all 133 page rows agree with their own timelines.
- Differences, all omissions of the page: the `ecb` row for other uses is shown as a note, not as a row with its
  condition; for eight records (`aes`, `ml-kem`, `ml-dsa`, `slh-dsa`, `lms`, `hss`, `xmss`, `xmss-mt`) the
  per-parameter notes of the related IR 8547 tables are collapsed into one line.
- Only on the page: the three "upcoming transition" groups with titles and descriptions (`g0` 4 records, `g1`
  10, `g2` 12; derivable from the timelines), short use labels, strength hints in the Parameters column, the
  build date.
- Only in the JSON: the 269 source quotes, condition types, source titles, OIDs of parameter values (curves),
  `quantum_vulnerable`, `function`, dataset and schema version.
- Consequence for the registry: the comparison is how the missing ECB row was found; nothing else is missing.

### 4.14 Decisions of 2027-01-01

`scripts/check.sh --tests` green (1512 tests, 29 checks); registry 950 entries (580 algorithm + 370 composite).
Scratch tooling: `decision_ike_groups.py`, `decision_ecdaa.py`, `decision_cnsa.py`, `decision_docs.py`.

- **Divergence pattern E, "NIST stricter than the other Authorities".** Rows where NIST is the single strictest
  authority and no single authority is the most permissive (tested after A to D). It holds the three P-256
  protocol rows (`ecdh-sha2-nistp256`, `ipsec-dh:group19`, `dnssec:ECDSAP256SHA256`).
- **CNSA convention.** An algorithm that CNSA 2.0 does not list is `non-approved` with `basis: scope`, as for NIST
  (D11): 197 status-less blocks got the status, 51 curve and hash values of ECDSA, ECDH and SHA that had no
  block got one. The note "Not in CNSA 2.0" is kept. **Limit chosen during the work:** only for the functions the
  suite names algorithms for (encryption, key establishment, signatures, hashing). The 69 blocks on key
  derivation, MAC, random bit generation, key wrapping, format-preserving modes and composite signatures stay
  without a status, because CNSA 2.0 names no algorithm for these functions and "not approved" would read as a
  verdict it does not give. The status document shows `⊘ Not approved` in 39 CNSA cells; brainpool, X25519,
  X448, secp256k1 and P-192 no longer show "Until 2030 / 2035".
- **Tier of `⊘ Not approved` (error found on the way).** The divergence computation had no tier for the symbol
  and read the cell through the word "approved" as tier 1. This also affected the NIST cells since step 7. The
  symbol is tier 4 now (with Deprecated: weaker than an explicit disallowance). Divergence figures: 219 rows, 33
  agree, 75 MAJOR, 9 MEDIUM, 102 minor; patterns A 32, B 11, C 6, D 19, E 3, other 4.
- **Joint statement.** Ed448 stays tagged for quick transition. IKE groups 1, 2 and 5 (`modp768`, `modp1024`,
  `modp1536` of FFDH and the three IPsec identifiers) carry the "most vulnerable" recommendation; the condition
  text says that the statement names groups 22 to 24 as examples and that the tag is a decision of 2027-01-01.
- **ECDAA.** New entry in `cr-asymmetric.yaml` (TCG `TPM_ALG_ECDAA`, 0x001A; pairing curves only, values
  `BN-P256` and `BN-P638`; NIST `non-approved` with the pairing recommendation of the joint statement; TCG
  approved). Catalogue row, glossary entry and three tests added.
- Check 24 no longer expects README links for documents listed by path in `.gitignore` (the two timelines
  documents are local working files for the time being).

#### 4.14.1 Carried further

Resolved in section 4.15.

### 4.15 Carried-over Items (2027-01-01)

`scripts/check.sh --tests` green (1513 tests, 29 checks). Scratch tooling: `decision_mqv.py`,
`decision_mqv_cdx.py`, `decision_d16.py`, `decision_d10.py`.

- **Check 28 is exact.** A value-level block without a record link is compared with the catalogue rows whose
  source quote it cites, no longer with "any record": 249 blocks against the cited rows, 85 against the linked
  record, 220 against the record of the entry. No registry change was needed; no block failed.
- **D10: the IETF `level` is folded into `term`.** 103 blocks of `ietf` and `ietf-ikev2` (`cr-ssh`, `cr-ipsec`,
  `cr-dnssec`, `cr-kerberos`) carry `term` and a derived `status`. Vocabulary in `authorities.yaml`, definitions
  from RFC 2119, for `must-` from RFC 8221 §2 and RFC 8247 §1.1 (three sources added): must → `mandatory`,
  must- → `conditional`, should → `approved`, may → `conditional`, should-not → `deprecated`, must-not →
  `disallowed`. This is the tier mapping of the divergence document. `level` is no longer an authority-block
  field (check 2 rejects it). `RegistryEntry.getIetfLevel()` and `getIetfIkev2Level()` read `term`.
  `scripts/generate_protocol_composites.py` emits `term` and `status`; its NIST overlays predate the revision, so
  it must not be used to regenerate the protocol files.
- **D16, AES-FF3-1.** `non-approved` with `basis: scope` on the entry and its implicit `fpeMode` (the catalogue
  has FF1 and FF3 only); the former `approved` is under `previous`.
- **D16, `krb:pkinit-rsa-2048`.** Components are `RSASSA-PKCS1-2048` and `RSAES-PKCS1-2048`; the block is derived
  from both (D14) and is disallowed through the PKCS #1 v1.5 key transport. The pre-revision block stays under
  `previous`; the note records the signature-only reading that was in force until 2027-01-01.
- **MQV curve list.** The closed list of `MQV` and `cdx:ECMQV` holds the fifteen NIST curves the catalogue
  assesses MQV on (P-192 to P-521, K-163 to K-571, B-163 to B-571). Nine new inline values per entry take the
  NIST block of the same ECDH value; K-163 and B-163 resolve through the curve entries, as for ECDH. Brainpool
  and other curves stay incompatible. `ECMQV-P-192` now validates (129 of 132 CycloneDX names of the catalogue;
  the other three are range abbreviations).

#### 4.15.1 Naming Choices

Kept as they are: the ids `RBG1`, `RBG2`, `RBG3`, `RBGC` and `SP800-90B`, the property names `conformance` and
`usage`, the alias `RSA-PKCS1-1.5`, the group names `modp1024s160`, `modp2048s224`, `modp2048s256`, the slash
spellings of SHA without OID.

Renamed (decision of 2027-01-01, `decision_auxfunction.py`): the parameter `hashAlgorithm` of `SP800-56C` and of its
four CycloneDX aliases is `auxFunction`, the name of the parameter catalogue and of the CycloneDX pattern. The
property of that name (`hash`, `HMAC`, `KMAC128`, `KMAC256`) is dropped; the five NIST rules list the parameter
values they cover (`SHA-1`, `HMAC-SHA-1`, …), with the same statuses as before. Pattern strings are unchanged.

### 4.16 Term Vocabularies of BSI, CNSA, IANA and TCG; Blocks on the new Entries (2027-01-01)

`scripts/check.sh --tests` green (1513 tests, 29 checks). Scratch tooling: `decision_terms_register.py`,
`decision_terms.py`, `decision_new_entry_blocks.py`. Later tranche of decision D9. Rule applied: a block gets a
`term` where the source document uses that word for the object; a status that is the registry's reading stays
without a term, as for NIST.

| Authority | Terms (→ status) | Blocks with a term | Blocks without |
|-----------|------------------|--------------------|----------------|
| IANA | `Y` → `recommended`, `N` → `not recommended`, `D` → `deprecated` | 197 of 197 | none |
| TCG | `tcg-standard` → `approved`, `tcg-legacy` → `deprecated`, `assigned` → no status | 20 of 20 | none |
| CNSA | `cnsa-2.0` → `approved`, `cnsa-1.0` → `transitional` | 16 of 365 | 246 `non-approved` (scope), 75 status-less, 19 `disallowed`, 9 `mandatory` |
| BSI | `recommended` → `recommended`, `not-recommended` → `not recommended` | 224 of 571 | 242 status-less notes, 49 `disallowed`, 34 `approved`, 12 `conditional`, 5 `transitional`, 2 `deprecated`, 3 `broken` |

- **IANA.** The terms are the values of the Recommended column, read from the cached IANA registries
  (`scripts/.iana-cache`, April 2026) by code point; definitions from RFC 9847 §3 (checked against the RFC text).
  The registry had recorded only recommended or not: 104 entries marked **D (discouraged)** were `not recommended`
  and are `deprecated` now. 61 entries are `N`, 32 are `Y`.
- **TCG.** Definitions verbatim from the Algorithm Registry Rev 1.35 §1. `assigned` is defined without a status
  (check 27 allows a term that is a classification without a posture); no block uses it yet.
- **CNSA.** The advisory defines no terms; `cnsa-2.0` and `cnsa-1.0` name the table of the advisory that lists
  the algorithm (Table IV and Table V).
- **BSI.** TR-02102 has no glossary; `recommended` is its word for listed mechanisms, `not-recommended` is used in
  running text. The introduction says that mechanisms not listed are not necessarily considered insecure, which
  is why unlisted mechanisms carry a note without a status.
- Eight sources added to `sources.yaml` (RFC 8447, RFC 9847, TR-02102-1, the CNSA 2.0 advisory, the TCG Algorithm
  Registry; RFC 2119, 8221 and 8247 came with D10).
- **Blocks on the entries added by the revision.** `HSS`: BSI `recommended` (TR-02102-1 §5.3.4.3 recommends
  LMS/HSS) and CNSA `mandatory` as for LMS. `KAS1`, `KAS2`: CNSA `cnsa-1.0` / `transitional` until 2035 (Table V:
  RSA key establishment by SP 800-56B, modulus of at least 3072 bits), BSI not addressed. `AES-FF3`, `RBG1`,
  `RBG2`, `RBG3`, `RBGC`, `SP800-90B`: the "not addressed" notes of their neighbours.

#### 4.16.1 For Review

- **CNSA `mandatory`.** Nine blocks (LMS, XMSS and their variants, HSS, and the values SHA-384, AES-256,
  ML-KEM-1024, ML-DSA-87) read `mandatory`; the advisory says "approved" and "use". They have no term, because
  `cnsa-2.0` maps to `approved`. Either they become `approved` with the term and a condition naming the required
  parameter, or they stay a registry reading.
- **BSI `disallowed`, `approved` and the other statuses without a term.** BSI does not use these words. In
  particular `RSAES-PKCS1` and `RSASSA-PKCS1` are `disallowed` with source "TR-02102-1 §1.5", while §1.5 says of
  PKCS #1 v1.5 padding that "it is not recommended to use this format in new systems" and that no practical
  attacks are known: the text supports `not-recommended`, not `disallowed`. The 105 blocks need a pass against
  the TR texts (part of the source citation audit).
- **TCG `assigned`.** About fifty objects carry a TCG identifier without a `tcg:` block (for example `EdDSA`,
  `SM2`, `LMS`, `P-521`, `SHA-512`, `GCM`). Their classification can be added from the registry tables.
- `scripts/generate_protocol_composites.py` still emits the IANA posture as recommended or not.

## 5. Open Questions

- Closed 2027-01-01: the joint statement of 2026-12-02 (ONCD, NSA, CISA; `.downloads/`) is read. It names no
  algorithm and no date, so it changes nothing in the registry; the governance document summarizes it.
- NIST IR 8214C (`.downloads/`, January 2026) was checked for a planned update of the schedule (2027-01-01). It is
  the "NIST First Call for Multi-Party Threshold Schemes". Its only statement on the transition is section 3.2: the
  planned disallowance of quantum-vulnerable signatures and public-key encryption "by 2035", with the IR 8547
  draft of November 2024 as reference, and that hybrid schemes stay possible. It predates the schedule of
  2026-12-30 and announces no revision of IR 8547. The two documents had cited it as a source for Triple DES,
  which it does not mention; that citation is removed.
- SP 800-131A Rev 3 and IR 8547 Rev 1 are not published yet (user, 2027-01-01): the catalogue lists both as final,
  without date or link. `.downloads/NIST.IR.8547.pdf` (October 2026) is the most recent IR 8547. Until the two
  documents appear, the registry relies on the quotes and locators the catalogue gives from them; when they appear,
  read them against the catalogue (currency sweep).
