# Validator: Severity and Compliance per Status (Proposal)

Date: 2027-01-02. State: D1 to D6 agreed and implemented on 2027-01-02 (section 6). Follows from the source citation
audit (`source-citation-audit-2027-01-02.md`, section 4.7), which added the statuses without verdict and several
hundred BSI blocks with `not recommended`, `transitional` and `ambiguous`.

## 1. Problem

The validator (`ae-pattern-validator`) turns the status of an authority block into a finding in two places, and the
two places disagree.

**Pattern validation** (`PatternValidator.postureDeviation`) raises a deviation per status:

| Status | Deviation today |
|:---|:---|
| `mandatory`, `recommended`, `approved` | none |
| `conditional` | INFO `CONDITIONAL_VALUE` |
| `pending`, `ambiguous`, `not addressed` | INFO `UNASSESSED_VALUE` |
| `not recommended` | **none** |
| `transitional` | **none** |
| `non-approved` | WARNING `NON_APPROVED_VALUE` |
| `deprecated` | WARNING `DEPRECATED_VALUE` |
| `disallowed`, `broken` | WARNING `DISALLOWED_VALUE` |
| block without `status`, or no block | none |

**Compliance** (`isFullyCompliant`) is computed three ways:

| Analyser | Rule today | `not recommended` | `transitional` | no verdict | no block / no status |
|:---|:---|:---|:---|:---|:---|
| Certificate, CMS | status ordinal up to `conditional` | not compliant | not compliant | not compliant | **compliant** |
| CBOM | no ERROR and no WARNING | **compliant** | **compliant** | **compliant** | **compliant** |

Consequences:

1. A BSI `not recommended` (198 blocks, for example `TLS_RSA_WITH_AES_128_CBC_SHA`, `ssh-rsa`, RSA 2048) produces
   no finding in pattern validation and a compliant CBOM, but a non-compliant certificate.
2. A certificate using an algorithm BSI does not address (`not addressed`, 242 blocks) is non-compliant, while one
   using an algorithm that has no BSI block at all is compliant. The registry now states silence explicitly, so
   the explicit statement is punished.
3. `transitional` (BSI 71, CNSA 9: "recommended until 2031") is non-compliant for certificates although the
   authority recommends it today.
4. `SecurityStatus.fromString` returns `APPROVED` for a missing and for an unrecognised status. 87 blocks carry a
   note and no status (`cnsa: { note: "Not in CNSA 2.0" }` 75 times, 12 NIST blocks on national algorithms); they
   count as approved. A misspelt status would too.
5. Implicit parameters (`checkImplicitParameters`) know `deprecated`, `disallowed` and `broken` only.

Blocks per authority and status (entry level, value level and rules; `previous` excluded):

| Status | bsi | cnsa | iana | ietf | ietf-ikev2 | nist | tcg |
|:---|---:|---:|---:|---:|---:|---:|---:|
| `mandatory` | 0 | 9 | 0 | 14 | 3 | 0 | 0 |
| `recommended` | 150 | 0 | 32 | 0 | 0 | 12 | 0 |
| `approved` | 0 | 7 | 0 | 23 | 6 | 624 | 17 |
| `conditional` | 1 | 0 | 0 | 37 | 8 | 44 | 0 |
| `pending` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ambiguous` | 96 | 0 | 0 | 13 | 0 | 0 | 0 |
| `not addressed` | 242 | 0 | 0 | 5 | 0 | 0 | 0 |
| `not recommended` | 198 | 0 | 61 | 0 | 0 | 0 | 0 |
| `transitional` | 71 | 9 | 0 | 0 | 0 | 0 | 0 |
| `non-approved` | 0 | 246 | 0 | 0 | 0 | 564 | 0 |
| `deprecated` | 0 | 0 | 104 | 14 | 0 | 247 | 3 |
| `disallowed` | 5 | 19 | 0 | 13 | 2 | 187 | 0 |
| `broken` | 0 | 0 | 0 | 0 | 0 | 39 | 0 |
| no status | 0 | 75 | 0 | 0 | 0 | 12 | 0 |

## 2. Proposal

### 2.1 One Classification, Used Everywhere

Each status belongs to one verdict class, defined once on `SecurityStatus` and used by pattern validation,
implicit parameters and all three analysers.

| Verdict class | Statuses | Deviation | Compliance |
|:---|:---|:---|:---|
| Accepted | `mandatory`, `recommended`, `approved` | none | compliant |
| Accepted with qualifier | `conditional`, `transitional` | INFO (`CONDITIONAL_VALUE`, new `TRANSITIONAL_VALUE` naming the end year) | compliant |
| No verdict | `pending`, `ambiguous`, `not addressed`, block without status, no block | INFO `UNASSESSED_VALUE` (none where there is no block) | not assessed |
| Objection | `not recommended`, `non-approved`, `deprecated` | WARNING (new `NOT_RECOMMENDED_VALUE`) | not compliant |
| Prohibition | `disallowed`, `broken` | WARNING `DISALLOWED_VALUE` | not compliant |

### 2.2 Three-Valued Compliance

`isFullyCompliant()` becomes a result with three values instead of a boolean:

- **compliant**: every algorithm is matched and has an accepted status;
- **not assessed**: no objection, but at least one algorithm has no verdict from the authority;
- **not compliant**: at least one objection, prohibition, unmatched OID or ERROR.

The CLI prints the value and the number of algorithms behind it (`Compliant: not assessed (2 of 5 algorithms
without a verdict from bsi)`). The boolean `isFullyCompliant()` stays as "compliant" in the strict sense, so
existing callers keep their meaning.

### 2.3 IANA "Recommended: N"

The IANA term `N` maps to `not recommended`, but RFC 8447 defines it as "has not been evaluated by the IETF and …
the IETF has made no statement". That is no verdict, unlike the BSI wording. Proposal: the vocabulary in
`authorities.yaml` gets an optional attribute on a term, `verdict: none`, set for IANA `N`. A block whose term
carries it is classified as "no verdict" although its status is `not recommended`. The 61 blocks and the
documents stay unchanged.

### 2.4 Missing and Unknown Status

- A block without `status` is "no verdict" (INFO), no longer approved.
- An unrecognised status string fails when the registry is loaded.

### 2.5 Not in This Proposal

- **Dated phases.** The validator reads the `status` of a block and does not evaluate `phases` against the current
  date. The registry is kept current by `scripts/validate_consistency.py` (a stale block fails the check), but a
  built JAR keeps the status of its build day. Evaluating `phases` at run time is a separate change.
- **Authority selection.** The default authority stays `nist`; nothing changes for runs without `--authority`.

## 3. Decisions Needed

| # | Question | Recommendation |
|:---|:---|:---|
| D1 | `not recommended`: WARNING and not compliant? | Yes. It is the authority's objection; INFO would hide 198 BSI statements |
| D2 | `transitional`: compliant with an INFO finding? | Yes. The authority recommends it today; the end year is in the message |
| D3 | No verdict: separate "not assessed" result instead of compliant or not compliant? | Yes. It removes the difference between explicit silence and a missing block |
| D4 | Exit code of the CLI for "not assessed" | 0, with the printed value; exit 1 stays for "not compliant" |
| D5 | IANA `N` as no verdict through a vocabulary attribute | Yes (alternative: change the 61 blocks to `not addressed`) |
| D6 | Block without status is no verdict; unknown status fails the load | Yes |

## 4. Effect

- **NIST (default authority):** no block has `not recommended`, `transitional` or a status without verdict. Only
  D6 has an effect: the 12 blocks without status (national and proprietary algorithms) turn from silently approved
  into "not assessed".
- **BSI:** 198 blocks start to raise a WARNING; 71 `transitional` blocks turn compliant with an INFO; 341 blocks
  without verdict turn from "not compliant" (certificate, CMS) or "compliant" (CBOM) into "not assessed".
- **CNSA:** 9 `transitional` blocks turn compliant with an INFO; the 75 note-only blocks turn into "not assessed".
- **IANA:** with D5 the 61 `N` blocks raise an INFO instead of nothing.
- **IETF:** 18 blocks without verdict turn into "not assessed".

## 5. Implementation Steps

1. `SecurityStatus`: verdict class per status; `fromString` strict (D6).
2. `Deviation`: `NOT_RECOMMENDED_VALUE`, `TRANSITIONAL_VALUE`; `PatternValidator.postureDeviation` and
   `checkImplicitParameters` use the classification.
3. Vocabulary attribute `verdict: none` in `authorities.yaml`, read by the registry loader; check in
   `scripts/validate_consistency.py` (D5).
4. Compliance result with three values in `CertificateAnalysisResult`, `CmsAnalysisResult` and
   `CBomAnalysisResult`; `Main` prints it (D3, D4).
5. Tests: one test per verdict class and analyser; adjust the existing expectations (`CBomAnalyserTest`,
   `InstanceValidationAsymmetricTest.statusWithoutVerdict_bsiIsReportedAtInfoLevel`).
6. Documentation: status table of the registry README, `registry-design-v2.md`, `validator-test-report.md`,
   test counts.

## 6. Implementation Record (2027-01-02)

D1 to D6 agreed by the user and implemented in `ae-pattern-validator`:

- `registry/Verdict.java` (new): the five verdict classes of section 2.1, per status and per authority block.
- `registry/AuthorityVocabulary.java` (new): reads `verdict: none` from `authorities.yaml`; set on IANA `N` (D5).
  `scripts/validate_consistency.py` accepts the key and allows the value `none` only.
- `SecurityStatus`: `UNSTATED` for a missing status; an unknown string raises an error, and
  `CryptographicRegistry.loadFamilies` fails on it (D6).
- `Deviation`: `NOT_RECOMMENDED_VALUE` (WARNING), `TRANSITIONAL_VALUE` (INFO, with the end year);
  `PatternValidator` reports through the verdict classes; implicit parameters also report `not recommended` and
  `non-approved` (D1, D2).
- `analysis/Compliance.java` (new): `COMPLIANT`, `NOT_ASSESSED`, `NOT_COMPLIANT`; `getCompliance()` on the three
  analysis results, `isFullyCompliant()` is true for `COMPLIANT` only. The CLI prints `true`, `false` or
  `not assessed (n … without a verdict)`; exit code 1 for `false` only (D3, D4).
- Tests: `VerdictTest` (5), `ComplianceTest` (10), three tests in `InstanceValidationAsymmetricTest`, two in
  `MainTest`, two CBOM fixtures; 1535 tests in 20 classes, all green.

Found while implementing:

1. **The analysers ignored the status of a parameter value.** An OID that belongs to a value (P-256 is the value
   `256` of the entry `P`) was judged by the entry alone; `P` has no status of its own, so P-256 counted as approved.
   `OidLookupResult` now carries the matched value and uses its block. Effect under NIST: the P-256 test
   certificate is `Compliant: false` (P-256 is `deprecated` by the transition schedule); README example and test
   adjusted.
2. **17 OIDs have no NIST block at all** and now read "not assessed" instead of compliant: the 13 composite
   ML-DSA X.509 signature entries of `cr-x509.yaml` and the four no-dash entries `SHA3224`, `SHA3256`, `SHA3384`,
   `SHA3512`, which own the SHA-3 OIDs in the index ahead of the canonical `SHA3` entry. Resolved on 2027-01-02:
   the 17 entries carry NIST blocks derived with the tooling of the NIST revision (composites: worst component
   status at each point in time; aliases: posture of the canonical pattern). Result: 7 composites `approved` until
   2028, 2 `conditional` (Brainpool), 4 `deprecated` (Ed25519, P-256); `SHA3224` `deprecated`, the other three
   `approved`.
3. **The CBOM analyser has no authority parameter**; `--authority` has no effect on `--cbom` (always NIST). Open.
4. **Curve entries have no BSI blocks** (BSI states its curves per mechanism), so a curve OID in a certificate is
   "not assessed" under BSI even where the mechanism is `transitional`. Open.

OID lookups per verdict class after the change (755 OIDs): NIST 136 accepted, 13 qualified, 16 no verdict (the
blocks without status on national and proprietary algorithms), 520 objection, 70 prohibition; BSI 105 / 23 / 619 /
8 / 0; CNSA 55 / 16 / 162 / 522 / 0.
