# Synchronisation Audit 2026-12-08

Result of a repository-wide staleness audit (three parallel read-only passes, spot-checked) and a proposal for keeping
derived content in sync before every commit. Status: **proposal — nothing in this file has been applied yet.**

Sources of truth used: the `cr-*.yaml` registry (570 algorithm + 370 composite entries, 751 OIDs), the Java sources and
tests, the surefire reports of 2026-12-08 (1410 tests, 17 classes), `pom.xml`, and the scripts. Not verifiable offline:
upstream counts (SPDX "127 identifiers", CycloneDX "246 curve names / 99 OIDs").

## 1. Diagnosis

`scripts/check.sh` is green, yet a large amount of derived content is stale. The existing 20 checks guard a handful of
headline numbers (entries, OIDs, test total, Summary Counts total, vocabularies); everything else that restates a fact
by hand has drifted. The drift falls into five kinds:

1. **Counts restated in prose** in several places (READMEs, plan, design record, demo).
2. **Hand-maintained tables that mirror a source** (test appendices, per-file tables, protocol tables, subType lists).
3. **Example commands and expected outputs** that no longer match the CLI.
4. **Schema and terminology descriptions** that predate the `parameters:` / `authorities:` / `remarks:` model.
5. **Scope summaries** that were not extended when content was added (SPDM, TCG, curves).

## 2. Findings

### 2.1 Root `README.md`

| Line | Claim | Actual |
|:---|:---|:---|
| 93 | `cryptographic-algorithms.md` summary | Omits §10 curves (133 of 541 rows), §18 padding, §19 composite, §25 frameworks |
| 95 | `cryptographic-parameters.md` is a "catalogue of algorithms grouped by family" | It is the `{placeholder}` parameter taxonomy (§1–§11) |
| 99 | Algorithm status "across three authorities" | Document also has a TCG column |
| 101 | Protocol status scope ends at DNSSEC | §9 SPDM exists |
| 103 | "230 protocol-level entries across 4 protocols" | 289 for those four; 370 across 7 protocols |
| 103 | TLS document "auto-generated … via `generate_protocol_composites.py`" | That script writes YAML only; §1–§11 are hand-maintained |
| 105 | "56 MAJOR / 23 MEDIUM / 77 minor … 217 rows" | Check 9: 45 / 9 / 101, 202 rows |
| 121 | "16 concrete issues" | 17 sections |
| 138 | Diagram "§10 lightweight & national standards" | §10 is BSI TR-02102-1 requirements; lightweight is unnumbered |
| — | File index | Not listed: `cryptographic-status.md`, four scripts, six management documents, registry README |

### 2.2 `ae-pattern-validator/README.md`

- Registry section: "9 YAML files", total 320, no curve or composite files; every per-file count is stale.
- Tests section: "752 tests across 15 test classes"; 11 of 15 per-class counts stale; two classes missing.
- Options table lacks `--authority`, `--verbose`, `-h`.
- Examples show the `--verbose` line format although table output is the default; jar name is wrong.
- Example outputs are wrong: `AES-999-GCM` message, SHA-1 (`DISALLOWED_VALUE`, not `DEPRECATED_VALUE`), missing
  `oid=…`, certificate example (`P-256 family=P`, `ECDH-publicKey`), CMS example (`[DISALLOWED]`).
- Java API: `AlgorithmRegistry` does not exist (`CryptographicRegistry`); `getFamily().getFamily()` is
  `getEntry().getId()`.
- Deviation codes: five missing (`PREFER_CANONICAL_PATTERN`, `IMPLICIT_PARAMETER_ISSUE`, `INCOMPATIBLE_CURVE`,
  `CONDITIONAL_VALUE`, `NON_APPROVED_VALUE`).
- "Segments field" / `segments: []` — the key is `parameters`.

### 2.3 Registry `README.md` (hand-written Parts)

- "25 alias definitions" → 64 alias prefixes on 59 entries; "222 parameter definitions" → 242 (200 with values or
  rules).
- `ietfIkev2:` → the key is `authorities.ietf-ikev2`; entry-level `note` → `remarks` (three places).
- `cdx:ECMQV` listed as non-deprecated; the non-deprecated set is PBMAC1, X3DH, J-PAKE, WOTSP, TLS1-PRF.
- Algorithm subTypes: `alias` and `family` are never used; actual 206 `fixed`, 1 `redirect`, 363 without.
- Composite subTypes: 8 of 23 missing (IPsec, Kerberos, DNSSEC).
- Composite schema: `description`, `remarks`, entry-level `oid`, `registries.iana.references` undocumented; the example
  entry contradicts the YAML.
- Authority fields: `status` marked required (607 blocks have none); status list has 5 of 10 values; `basis`,
  `condition`, `level`, `useUpTo`, `requires` undocumented; `ietf-ikev2` missing from the authority IDs.
- TCG overlay locations and the parameter-type list (`curve` missing) are incomplete.
- REVIEW: README says "TCG Algorithm Registry v2.0"; 18 YAML sources say "Rev 1.35".

### 2.4 `management/validator-test-report.md`

- "All 78 symmetric families": 78 of 89 entries are asserted in the named class. Not asserted in any instance test:
  `SM1`, `SSF33`, the eight mode entries (`CBC` … `OFB`), `HAS-160`, and the PQC entries `AIMer`, `HAETAE`, `NewHope`,
  `SPHINCS-256`, `qTESLA` ("All 49 PQC families" → 44). These are **test coverage gaps**, not only wording.
- `equivalentPattern` does not exist in the code (it is `preferredPattern`).
- Appendix A heading says 294, has 295 rows, and 43 family-asserting instance patterns are missing (337 expected).
- Appendix B heading says 149, has 151 rows; 16 rows match no test (6 superseded spellings, 10 `cdx:` ids that no
  longer exist) and 14 tested templates are missing.

### 2.5 `management/registry-demo.md`

- "19 checks" (twice), "788 tests across 16 test classes", "last three checks".
- Wrong expectations: `OK / WARN / ERROR` (label is `FAIL`); `--authority bsi 3DES-CBC` returns OK; MD5, SHA-1, RC4,
  DES-CBC return WARN, not ERROR; `--oid 2.16.840.1.101.3.4.3.17` is ML-DSA-44, not ML-DSA-87; expected `draft` and
  `withdrawn` lists (12 and 41 actual).
- REVIEW: `--oid 1.3.6.1.5.5.7.6.1` is not found; the demo's `test-signed-rsa.p7` is a 0-byte file (the tests use
  `test-signed-rsa.der`).

### 2.6 `management/registry-design-v2.md`, Taxonomy Documents, Plan

- Design record "Current State": 546 entries / 12 files / 191 OIDs / 786 tests / 6 authorities; 8 of 23 composite
  subTypes.
- Category and lifecycle taxonomy documents still say "proposed" / "when adopted" and "342 entries across 9 files";
  several examples contradict the YAML (KMACXOF and TupleHash as XOF, A5 as stream cipher, SM2 as encryption,
  `padding` and `mode/tweakable` categories that do not exist; Picnic as broken, Skipjack as legacy, MD5/DES NIST status,
  `spdx:rsa` as `unspecific`).
- `content-update-plan.md`: section tree for 6.x, `segments` / `status:` / `family:` terminology, the "current sizes"
  table (8 of 12 stale), the check list (16 of 20), "342/342", "26 leaf categories across 11 branches" (32 across 10),
  "27-row Summary Counts table" (24).

### 2.7 Top-level Catalogue Documents

- `cryptographic-algorithms.md`: Summary Counts categories sum to 545 against a total of 541 (five rows wrong); the SPDX
  coverage, Coverage Model and Coverage by Scope tables do not add up to the catalogue (385, 364 and 407 against 541);
  taxonomy tree lacks §18; "four algorithm patterns" before a list of five.
- `cryptographic-authority-inconsistencies.md`: all statistics stale (see 2.1); "6-tier" vs "eight tiers" vs the
  script's six; most example rows no longer match the status files; pattern counts A (~25 vs 20) and D (~6 vs 8).
- `cryptographic-registry-inconsistencies.md`: "338 families across 9 YAML files"; deprecated CycloneDX entries 29 vs 31
  vs 31 actual; "4" CycloneDX-only (5); `cdx:TLS1-PRF` described as unregistered; a "new families" table of ten `cdx:`
  ids that do not exist; deprecated SPDX entries 24 (34, ten undocumented); six vs eight resolution mechanisms; `note`
  vs `remarks`.
- `cryptographic-tls-cipher-suites.md`: §1–§11 tables are a stale subset — 230 of 289 entries (27 TLS, 18 SSH, 14 IPsec
  ids missing); `iana.recommended` is `authorities.iana.status`.
- `cryptographic-governance.md`: approximate counts drifted (hash ~37 vs 46, MAC ~15 vs 20, modes ~35 vs 32, "32 + 2"
  PQ signature sets vs 30 + 2).
- Scope summaries omitting SPDM in four places; "Last updated" lines older than the last change in three documents;
  CNSA legend entry "🚫 Not in CNSA" is used by no cell.
- REVIEW: eight generated NIST cells in `cryptographic-algorithm-status.md` cite TR-02102-1 (e.g. `ML-KEM-768`) —
  possible column mix-up in the YAML or generator.
- REVIEW: `inventory/README.md` version rules vs the sheets (three OpenJDK majors; single-row BOM components;
  reference implementations in the BOM).

### 2.8 Scripts

- Docstrings of `generate_status_tables_from_yaml.py` and `generate_protocol_composites.py` understate inputs and
  outputs; `check.sh --help` prints four lines of code; check 11 title still says `ietfIkev2`.

### 2.9 Found accurate

Relative links and section references (0 broken of 82), all per-class test counts, SPDX and CycloneDX coverage sections
of the test report, per-protocol composite counts in the registry README, vocabularies, autogen blocks, inventory schema
description, dependency versions.

## 3. Proposal: Keeping Everything in Sync

Principle: **a fact is stated once by hand, or generated, or checked.** A hand-written restatement with no guard is
removed.

### 3.1 Generate instead of Maintain (extend `generate_status_tables_from_yaml.py`)

- [ ] Registry README: overview numbers, both file tables, subType lists.
- [ ] Validator README: registry table and test table.
- [ ] Test report: per-class counts (from surefire), Registry Statistics, Appendix A and B (extracted from the test
  sources).
- [ ] TLS document §1–§11 tables and the §8 summary (from the composite YAMLs).
- [ ] Authority-inconsistency statistics (from check 9's computation).
- [ ] `cryptographic-algorithms.md` Summary Counts per category (from section row counts).

### 3.2 Remove volatile Numbers from Prose

- [ ] Root README, design record, demo, plan, governance: replace restated counts by a link to the one generated
  location, or keep them inside an autogen block.

### 3.3 New Checks (`validate_consistency.py`)

- [ ] Stale-term lint over documentation: `segments`, entry-level `note`, `AlgorithmRegistry`, `ietfIkev2`,
  `equivalentPattern`, "N checks" vs the actual number.
- [ ] Every `cdx:` / `spdx:` id mentioned in a document exists in the YAML.
- [ ] Heading counts ("(93 patterns)") equal their table rows; sub-totals add up to stated totals.
- [ ] Root README lists every top-level document, script and management file.
- [ ] Every registry entry is asserted by at least one instance test (closes the gaps in 2.4).
- [ ] Documented CLI examples are executed and compared (golden-output test in the Maven suite), covering the validator
  README and the demo.

### 3.4 One-off manual Corrections

- [ ] Everything in section 2 that is neither generated nor removed: wrong examples, schema descriptions, "proposed"
  wording, scope summaries, REVIEW items.

### 3.5 Enforcement before every Commit

- [ ] `scripts/check.sh` as the single gate (already repaired on 2026-12-08: it selects the workspace venv).
- [ ] Git `pre-commit` hooks in the outer repository and in the submodule that run `scripts/check.sh`, and
  `scripts/check.sh --tests` when YAML or Java files are staged. Hooks are local and are installed by the user.
- [ ] `check.sh` fails when the surefire reports are older than the newest YAML or Java source (stale test evidence).

### 3.6 Suggested Order

1. 3.5 hook plus 3.3 lint checks (cheap, stops further drift).
2. 3.4 corrections for the READMEs and the demo (most visible).
3. 3.1 generators, starting with the test report appendices and the TLS tables (largest hand-maintained mirrors).
4. 3.2 clean-up of remaining restated numbers.
5. Test coverage gaps and REVIEW items.
