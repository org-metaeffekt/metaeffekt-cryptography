# Synchronisation Audit 2026-12-08

Result of a repository-wide staleness audit (three parallel read-only passes, spot-checked) and a proposal for keeping
derived content in sync before every commit. Status: **steps 1 to 4 of section 3.6 applied on 2026-12-08** (see section 4); step 5 is open. Sections 1 and 2 describe the state found by the audit, before the corrections.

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

- [x] Registry README: overview numbers, both file tables, subType lists — kept hand-written (the tables carry
  prose) and guarded by the new check 25 instead of generated.
- [x] Validator README: registry table and test table — counts removed in step 2; nothing left to generate.
- [x] Test report: Registry Statistics, Appendix A and B (extracted from the test sources). Per-class counts stay in
  the hand-written table, guarded by check 8 against surefire.
- [x] TLS document §1–§11 tables and the §8 summary (from the composite YAMLs).
- [x] Authority-inconsistency statistics (from check 9's computation).
- [x] `cryptographic-algorithms.md` Summary Counts per category (from section row counts).
- [x] Divergence tables of `cryptographic-authority-inconsistencies.md` (MAJOR rows per pattern, MEDIUM rows, minor
  rows by direction, pattern overview) and the pattern-type counts of `cryptographic-algorithms.md` (step 4).

### 3.2 Remove volatile Numbers from Prose

- [x] Root README, design record, demo, plan, governance: replace restated counts by a link to the one generated
  location, or keep them inside an autogen block. Historical records (design record state, completed plan items) keep
  their figures and are labelled as dated.

### 3.3 New Checks (`validate_consistency.py`)

- [x] Check 21 — stale-term lint over documentation: `segments`, `AlgorithmRegistry`, `ietfIkev2`,
  `equivalentPattern`, "N checks" vs the actual number. Entry-level `note` is not linted (the word is legitimate inside
  authority blocks).
- [x] Check 22 — every `cdx:` / `spdx:` id mentioned in a document exists in the YAML.
- [x] Check 23 — heading counts ("(93 patterns)") equal their table rows; sub-totals add up to stated totals.
- [x] Check 24 — root README links every top-level document, script, management and inventory file.
- [ ] Every registry entry is asserted by at least one instance test (closes the gaps in 2.4).
- [ ] Documented CLI examples are executed and compared (golden-output test in the Maven suite), covering the validator
  README and the demo.

### 3.4 One-off manual Corrections

- [x] Everything in section 2 that is neither generated nor removed: wrong examples, schema descriptions, "proposed"
  wording, scope summaries.
- [ ] REVIEW items (sections 2 and 4.3) — step 5.

### 3.5 Enforcement before every Commit

No git hooks (decision 2026-12-08): the checks are run by us as a regular routine, not enforced by the build.

- [x] `scripts/check.sh` as the single gate (it selects the workspace venv; with `--tests` the suite runs first).
- [x] Routine: `scripts/check.sh` after every content change; `scripts/check.sh --tests` whenever YAML or Java files
  changed and always before changes are handed over for commit. The result is stated in the hand-over.
- [x] `check.sh` fails (check 8) when the surefire reports are older than the newest YAML or Java source (stale test evidence),
  so a skipped test run is visible.

### 3.6 Suggested Order

1. 3.5 routine and stale-evidence guard plus 3.3 lint checks (cheap, stops further drift).
2. 3.4 corrections for the READMEs and the demo (most visible).
3. 3.1 generators, starting with the test report appendices and the TLS tables (largest hand-maintained mirrors).
4. 3.2 clean-up of remaining restated numbers.
5. Test coverage gaps and REVIEW items.

## 4. Progress

### 4.1 Applied 2026-12-08 (Steps 1 and 2)

- `scripts/validate_consistency.py`: checks 21–24 added; check 8 extended by the stale-evidence guard.
- `scripts/check.sh`: test suite runs before the consistency validator; no restated check count; `--help` fixed.
- `ae-pattern-validator/README.md`: options, all examples (re-run against the current CLI), Java API, deviation
  codes, `parameters` terminology; registry and test sections no longer restate counts.
- Registry `README.md`: alias and parameter counts, subType tables, both schemas, authority fields and ids, TCG overlay
  locations, parameter types, field order.
- `management/registry-demo.md`: expected results, OIDs, CMS fixture, check and test counts, `check.sh` routine.
- Root `README.md`: document summaries, unguarded counts removed, Management section and script index added.
- `management/validator-test-report.md`: Appendix B aligned with the template tests (16 stale rows removed, 14 added,
  149 rows); Appendix A total corrected to 295; per-class descriptions state the real coverage.
- `cryptographic-registry-inconsistencies.md`: the five SP 800-185 rows no longer name non-existent `cdx:` ids.

### 4.2 Applied 2026-12-08 (Step 3)

New module `scripts/autogen_derived.py` (renderers), wired into `scripts/generate_status_tables_from_yaml.py`. A
section whose marker pair is missing is now an error instead of a warning.

| Document | Generated section | Source | Effect |
|:---|:---|:---|:---|
| `management/validator-test-report.md` | Appendix A | test sources | 295 → 337 patterns |
| `management/validator-test-report.md` | Appendix B | test sources | 149 patterns (unchanged content) |
| `management/validator-test-report.md` | Registry Statistics | `cr-*.yaml` | same figures, examples now derived |
| `cryptographic-tls-cipher-suites.md` | §1–§7, §9–§11 tables | composite YAMLs | 230 → 289 entries; existing rows unchanged |
| `cryptographic-tls-cipher-suites.md` | §8 summary | composite YAMLs | all 7 protocols, 370 entries |
| `cryptographic-algorithms.md` | Summary Counts | catalogue rows | 5 category counts corrected; sums to 541 |
| `cryptographic-authority-inconsistencies.md` | divergence statistics | status documents | 217 → 202 rows; 45 / 9 / 101 |

Rules built into the generators:

- Appendix A and B list every pattern validated with an asserted registry entry, grouped by the registry file of that
  entry. `SpdxCoverageTest` and `CycloneDxCurveCoverageTest` are excluded (own report sections), so the `Magma` row,
  which only the SPDX test produced, is no longer in Appendix A.
- Summary Counts are defined by `SUMMARY_SPEC` (label → catalogue sections, subsections, crypto class). The generator
  fails when a catalogue row is not counted exactly once, so a new section cannot be forgotten. The two rows of §27
  (ISAAC, ANSI X9.31) were previously folded into "Non-cryptographic PRNGs" and now have their own row.
- TLS 1.2 cipher suites are assigned to §2–§5 by their IANA name; an unknown name pattern is an error.

Check 25 added: registry README figures (per-file entry counts, alias, parameter, implicit-parameter and per-protocol
counts) and documentation of every subType in use.

### 4.3 Applied 2026-12-08 (Step 4)

Generated (new AUTOGEN sections, renderers in `scripts/autogen_derived.py`):

- `cryptographic-authority-inconsistencies.md`: all divergence tables. Every MAJOR row is assigned to one pattern by
  the authority that stands apart: A CNSA stricter, B BSI stricter, C IETF more permissive, D BSI more permissive,
  plus "Other". The former hand-written patterns D (migration window) and E (coverage anomaly) are merged into D,
  because rows with a BSI deadline are at most MEDIUM under the tier rules. The hand-written "Reason" columns are
  gone; the tables name the source section whose Notes column explains the row. The tier table now shows the six
  tiers the script uses (it described eight).
- `cryptographic-algorithms.md`: pattern-type counts of the Coverage Model (87 parameterised, 411 fixed, 43 without
  pattern; the text said ~62 / ~295 / 7).

Corrected by hand:

- `cryptographic-algorithms.md`: taxonomy tree gained §18; "five algorithm patterns"; the SPDX table of approximate
  counts became three statements without unguarded numbers; the Coverage by Scope table carries a REVIEW note (its
  counts are an April 2026 analysis that cannot be re-derived offline).
- `cryptographic-registry-inconsistencies.md`: `patternStatus` / `preferredPattern` / `remarks` terminology and the
  `PREFER_CANONICAL_PATTERN` hint; `cdx:TLS1-PRF` described as registered and moved to the CycloneDX-only families
  (5); `cdx:RSA-X931` and ten condensed SPDX identifiers added to the family tables; restated family counts removed.
- `cryptographic-governance.md`: approximate category counts replaced by a link to the Summary Counts.
- Status documents: SPDM in the scope summaries; "Last updated" lines turned into dated change notes; CNSA legend
  matches the cell wording.
- `management/registry-design-v2.md`: subType lists; "Current State" relabelled as the historical state after the
  migration with pointers to the current figures.
- `management/registry-category-taxonomy.md`, `management/registry-lifecycle-taxonomy.md`: "proposed" → adopted;
  examples aligned with the YAML (no `padding` / `mode/tweakable` category; RC4 instead of MD5 as the
  broken-versus-disallowed example; DES `nist.status: broken`; Picnic and Skipjack removed from the wrong lists;
  `spdx:rsa`); implementation plans marked as completed records.
- `management/content-update-plan.md`: dependency tree for phase 6, `authorities.<id>.status` terminology, sizes
  table labelled as not maintained, Summary Counts item closed, verification via `scripts/check.sh --tests`.
- `scripts/generate_protocol_composites.py`: docstring states all six outputs and that it writes YAML only.

### 4.4 Found while applying (REVIEW)

- The same certificate signature (`RSASSA-PKCS1-SHA-256`) is labelled `[DISALLOWED]` by `--cert` and `[DEPRECATED]`
  as `embeddedCert.signatureAlgorithm` by `--cms`.
- `Main`'s help text and unknown-authority message omit `ietf-ikev2`, which the CLI accepts.
- `AES-999-GCM` reports "not in the controlled vocabulary for mode" plus `EXTRA_SEGMENT: GCM`: an unknown key length
  is attributed to the next parameter because `keyLength` is optional.

- **Authority key mix-up in the registry (found in step 4, fixed 2026-12-08).** Twelve parameter-value `nist:`
  blocks carried BSI postures: `SHA` variants 1, 224, 256, 384, 512, 512/224, 512/256, `ML-KEM` 512 / 768 / 1024 and
  `ML-DSA` 44 / 65 / 87 (present since the v2 migration, submodule commit `0f1c14c`). The blocks were moved to `bsi:`
  unchanged. The NIST postures were restored from the hand-written status tables that preceded the YAML-driven
  regeneration (`cryptographic-algorithm-status.md` before commit `51333dc`): SHA-1 deprecated (SP 800-131A Rev 2
  §9), SHA-224 transitional until 2030, SHA-256 / 384 / 512 / 512/256 recommended, ML-KEM-768 and ML-DSA-65
  recommended, the other ML-KEM and ML-DSA parameter sets approved. The twelve rows of
  `cryptographic-algorithm-status.md` were regenerated; the divergence tables followed (MAJOR 45 → 43). No test
  asserted the wrong verdicts, so the suite needed no change.
  - REVIEW: `SHA-512/224` had no row in the old tables; it was given the SHA-224 posture (same 112-bit strength).
  - REVIEW: the SHA-224 horizon cites SP 800-131A Rev 3 IPD, as the Notes column of the status table does.
- **BSI postures recorded on the family only.** Pattern D of the divergence tables still lists `HMAC-SHA-1`,
  `HMAC-MD5`, `DSA-1024-*`, `ECDSA-[P-192|secp192r1]` and `DSA-[2048|3072]-…` with BSI `✅ Recommended`: the entries
  carry the BSI posture at entry level and no value-level BSI override for the weak variants. Needs a pass against
  TR-02102-1.
- `scripts/generate_status_tables.py --apply` would currently also rewrite eight ECDH / ECDSA rows and `TLS10-PRF-*`
  (it does not resolve the curve-typed postures; e.g. it would set `ECDH-secp256k1` NIST to recommended). Only the
  twelve rows above were taken over; the tool needs the curve resolution before it can be applied wholesale.
- Registry postures and categories that look wrong and need a source check: `A5/1` and `A5/2` are
  `category: rng/non-crypto`; `Picnic`, `SM2` and `Lucifer` carry `nist.status: approved`.
- `scripts/generate_status_tables.py --check` reports 3 discrepancies (the ECDH / ECDSA rows named above) and is not part of
  `scripts/check.sh`.

### 4.5 Still open from Section 2

Not yet corrected: the per-class descriptions of the test report (they change with step 5), the Coverage by Scope
table of `cryptographic-algorithms.md` (needs a new comparison with the CycloneDX registry), and all REVIEW items.
