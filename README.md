# {metæffekt} Cryptography

Aggregates information on cryptographic algorithms, random number generators, and associated parameters. 
Covers a pattern-based approach for the evaluation of algorithms and generators.

> [!WARNING]  
> The content in this repository is aggregated with artificial intelligence (Claude and partially Gemini). 
> There is absolutely no claim on completeness and correctness. All usages are at your own risk.

## Introduction

Cryptography is a key asset of modern software. It supports protecting data (confidentiality, integrity, authenticity)
as well as functional authority (grants, claims).

Modern software systems depend on a rich and evolving ecosystem of cryptographic algorithms and protocols. Symmetric
ciphers such as AES protect data at rest and in transit; asymmetric schemes based on RSA, elliptic curves, or lattices
underpin key exchange, digital signatures, and certificate infrastructure; hash functions provide the integrity backbone
of everything from version control to blockchain ledgers. Together these primitives form layered security architectures
that guard communications, authenticate identities, authorise access, and establish provenance across distributed
systems.

The choice of cryptographic algorithm is never purely academic. It carries concrete engineering consequences:
performance budgets, key and signature sizes, hardware acceleration availability, side-channel exposure, and
compatibility with standards such as FIPS 140-3, ETSI, or the Common Criteria. At the same time, the threat landscape
evolves continuously. Cryptanalytic breakthroughs, implementation flaws, and emerging computational paradigms — most
notably large-scale quantum computing — periodically invalidate previously secure primitives and force ecosystem-wide
migrations.

Quantum computing poses a structural threat to the public-key algorithms that underpin most of today's internet
security. Shor's algorithm can break RSA and elliptic-curve discrete-logarithm schemes in polynomial time on a
sufficiently powerful quantum computer. In response, NIST concluded a multi-year standardisation process in 2024,
publishing FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) as the first post-quantum cryptography (PQC)
standards, with FN-DSA (Falcon) and HQC following. Organisations must now plan and execute migrations from classical to
quantum-resistant algorithms before cryptographically relevant quantum computers become available — a transition
complicated by the sheer breadth and depth of cryptographic usage across modern software stacks.

Effective governance of cryptographic assets therefore requires systematic visibility into what algorithms are deployed,
where, in which versions, and under which configurations. Without this inventory — commonly pursued through Software
Bill of Materials (SBOM) practices and cryptographic agility frameworks — organisations cannot assess their exposure,
prioritise remediation, or demonstrate compliance. Identifying, classifying, and tracking cryptographic algorithms at
the software-component level is the prerequisite for any meaningful migration or risk management programme.

## Purpose

This repository aggregates information on cryptographic materials. It tries to convey and
explain the complexity of the domain. It is intended to foster discussion on how to collaboratively 
organize this data and make it usable to all concerned parties.

For a summary of questions tried to answer see [cryptographic-governance.md](cryptographic-governance.md).

## License

Please note that this content is based on public data sources. Primarily:

* https://github.com/spdx/cryptographic-algorithm-list (Creative Commons Zero Universal 1.0)
* https://github.com/CycloneDX/specification/blob/master/schema/cryptography-defs.json (Apache License 2.0)
* https://groups.google.com/a/list.nist.gov/g/pqc-forum (individual copyrights, licenses and trademarks apply)
* [NIST FIPS 203](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf) (ML-KEM), [FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf) (ML-DSA), [FIPS 205](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf) (SLH-DSA), FIPS 206 (FN-DSA; in development, no public draft published as of October 2026) — public domain
* [NIST SP 800-57 Part 1 Rev 5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf), [SP 800-57 Part 2 Rev 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt2r1.pdf), [SP 800-57 Part 3 Rev 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57Pt3r1.pdf), [SP 800-131A Rev 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf) (superseded), [NIST Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions) (schedule and status catalogue of 2026-12-30; snapshot in `sources/nist/`) — public domain
* [USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) (ODNI, ONCD, NSA, CISA, NIST; 2026-12-30) — US Government work
* [NIST SP 800-56A Rev 3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf) — *Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography*, April 2018 — public domain
* [NIST SP 800-186](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf) — *Recommendations for Discrete Logarithm-Based Cryptography: Elliptic Curve Domain Parameters*, February 2023 — public domain
* [NIST SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf) — *Recommendation for Stateful Hash-Based Signature Schemes*, October 2020 — public domain
* [NIST SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final) — *Ascon-Based Lightweight Cryptography Standards*, 2023 — public domain
* [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.html) v2026-01, [TR-02102-2](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.html) v2026-01, [TR-02102-3](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-3.html) v2026-01, [TR-02102-4](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-4.html) v2026-01 — public domain
* [NSA Cybersecurity Advisory PP-22-1338](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF): *Announcing the Commercial National Security Algorithm Suite 2.0* (CNSA 2.0), September 2022, Version 1.0 — public domain
* [ENISA — *Post-Quantum Cryptography: Current state and quantum mitigation*](https://www.enisa.europa.eu/publications/post-quantum-cryptography-current-state-and-quantum-mitigation), v2, May 2021. Authors: Ward Beullens et al. DOI: [10.2824/92307](https://doi.org/10.2824/92307). © European Union Agency for Cybersecurity (ENISA), 2021 (reproduction authorised, source acknowledged).
* [RFC 9180](https://www.rfc-editor.org/info/rfc9180) — *Hybrid Public Key Encryption (HPKE)*, February 2022 — IETF (Revised BSD License)
* [RFC 9881](https://www.rfc-editor.org/info/rfc9881) — *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA)*, October 2025 — IETF (Revised BSD License)
* [RFC 9935](https://www.rfc-editor.org/info/rfc9935) — *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)*, March 2026 — IETF (Revised BSD License)
* [draft-ietf-lamps-pq-composite-sigs-15](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) — *Composite ML-DSA for use in X.509 Public Key Infrastructure*, February 2026 — IETF Internet-Draft (work in progress); (Revised BSD License)
* [NIST IR 8545](https://nvlpubs.nist.gov/nistpubs/ir/2025/NIST.IR.8545.pdf) — *Status Report on the Fourth Round of the NIST Post-Quantum Cryptography Standardization Process*, March 2025 — public domain
* HQC submission team — *Hamming Quasi-Cyclic (HQC)*, specification document v2025-08-22, [pqc-hqc.org](https://pqc-hqc.org) (individual authors; code in the public domain)

The aggregation and enhancement of the content are provided under Creative Commons BY-SA 4.0, 
Copyright (c) 2026-2027 metaeffekt GmbH.

## Disclaimer

The content in this repository is ingested with artificial intelligence (Claude and partially Gemini). There is
absolutely no claim on completeness and correctness. All usages are at your own risk.

All company names, organization names, license names, algorithm names, method names, and product names mentioned in 
this documentation are used for identification purposes only. A trademark is explicitly identified as registered or
unregistered trademark only if required by the license terms.

If you see any infringement of terms and conditions in this metadata-level aggregation. Please report immediately such
that adjustments can be applied accordingly.

## Content

- **[cryptographic-governance.md](cryptographic-governance.md)** — Framing document for the governance challenge: five questions every organization should be able to answer about its cryptographic posture, why the quantum transition makes inventory urgent now, what a Cryptography Bill of Materials enables, and the scale of the taxonomy required to make it meaningful. Starting point for non-technical stakeholders and outreach.

- **[cryptographic-algorithms.md](cryptographic-algorithms.md)** — Algorithm table covering the full taxonomy organised by function: symmetric ciphers, block cipher modes, hash functions, MACs, key encapsulation (classical + PQC KEMs), digital signatures (stateless classical + PQC, stateful hash-based), key agreement, named elliptic curves and groups (the largest section), KDFs, password hashing, DRBGs, OS entropy APIs, non-cryptographic PRNGs, padding and encoding schemes, composite/hybrid constructs, and PKCS/protocol frameworks. PQC algorithms (ML-KEM, ML-DSA, SLH-DSA, FN-DSA) are integrated into their functional sections rather than separated. Each row includes id, name, crypto class, OID, CycloneDX pattern example, and references.

- **[cryptographic-parameters.md](cryptographic-parameters.md)** — Parameter taxonomy: every `{placeholder}` that appears in a CycloneDX algorithm pattern, grouped by parameter category (§1 size and length, §2 mode and variant, §3 hash and digest, §4 curve and group, §5 authentication and tag, §6 KDF and password, §7 padding and IV, §8 protocol and miscellaneous). Each entry lists canonical values and the algorithms using it. §9 covers PQC-internal parameters (ML-KEM, ML-DSA, SLH-DSA, FN-DSA) with parameter-set tables including public-key, secret-key, ciphertext, and signature sizes in bytes; §10 the BSI TR-02102-1 parameter requirements; §11 SP 800-57 cryptoperiods and key management.

- **[random-number-generators.md](random-number-generators.md)** — Catalogue of deterministic and non-deterministic random number generators (DRBGs and TRNGs). Covers SP 800-90A/B/C families, OS entropy sources, and platform-specific APIs. Each entry lists construction type, security strength, seeding requirements, and CycloneDX RNG pattern strings.

- **[cryptographic-algorithm-status.md](cryptographic-algorithm-status.md)** — Algorithm-level security status (approved/deprecated/disallowed/broken) compared across three authorities: **NIST** (transition schedule of 2026-12-30, FIPS 197/180-4/186-5/202/203/204/205), **BSI** (TR-02102-1 v2026-01), and **NSA CNSA 2.0** (PP-22-1338), plus a **TCG** column carrying the TCG Algorithm Registry identifiers and classification. Organised by function: key encapsulation (§4, incl. ML-KEM), digital signatures stateless (§6, incl. ML-DSA/SLH-DSA/FN-DSA) and stateful (§7), symmetric, hash, MAC, key agreement, KDFs, RNGs. PQC candidates and non-standardised algorithms in §11. Includes security strength equivalence tables (§14) and cryptoperiod recommendations.

- **[cryptographic-protocol-status.md](cryptographic-protocol-status.md)** — Protocol-specific deployment guidance with multi-authority comparison columns (**IETF** / **NIST** / **BSI**, plus **CABF** for §5 PKI): SSH cipher suites (RFC 9142, BSI TR-02102-4), IPsec/IKEv2 (RFC 8221/8247, BSI TR-02102-3), NSA CNSA 2.0 algorithm requirements and migration timeline, quantum threat context (ENISA), PKI key management (CABF BR, SP 800-57 Part 3), S/MIME, Kerberos (RFC 6649/8429), DNSSEC (RFC 8624, RFC 8945), and SPDM (DMTF DSP0274 v1.4.0).

- **[cryptographic-status.md](cryptographic-status.md)** — Redirect stub: the former combined status document was split into the two status documents above.

- **[cryptographic-tls-cipher-suites.md](cryptographic-tls-cipher-suites.md)** — Decomposition of TLS cipher suites, supported groups, and signature schemes into their component algorithms. Also covers SSH, IPsec, and X.509 composite algorithms, each decomposed into algorithm patterns resolvable against the YAML registry. The decomposition tables and the summary (§1–§11) and the BSI/NIST comparison tables (§12–§13) are generated from the composite YAMLs by `scripts/generate_status_tables_from_yaml.py`.

- **[cryptographic-authority-inconsistencies.md](cryptographic-authority-inconsistencies.md)** — Cross-authority comparison report identifying where IETF, IANA, NIST, BSI, NSA CNSA 2.0, and CA/Browser Forum disagree on algorithm status. Classifies the divergences across both status files as MAJOR / MEDIUM / minor and groups the MAJOR ones into patterns by the authority that stands apart (CNSA stricter, BSI stricter, IETF interop retention, BSI more permissive). The statistics and all divergence tables are generated from the two status documents (same computation as check 9 of `scripts/validate_consistency.py`); pattern descriptions and reconciliation guidance are hand-written.

- **[cryptographic-glossary.md](cryptographic-glossary.md)** — Plain-language explanations of all terms and abbreviations used across this repository, written for readers without a mathematics background. Covers cryptographic primitives, protocol concepts, standardisation bodies, post-quantum terminology, and SBOM/CycloneDX notation. Includes an abbreviation quick-reference table.

## Inventory of Implementations

- **[inventory/README.md](inventory/README.md)** — Explains the inventory directory: the purpose, scope, version-coverage scheme, and column schema of the two spreadsheets below. The spreadsheets are the source of truth; the README describes them rather than duplicating their per-entry contents.

- **[inventory/ae-cryptography-asset-inventory.xlsx](inventory/ae-cryptography-asset-inventory.xlsx)** — Asset inventory: the runtimes and libraries that implement cryptographic functions, each annotated with the algorithm patterns it supports (the join key to the algorithm catalogue). Tracks the last two maintained major versions per library. Covers PQC reference implementations and frameworks, production libraries and runtimes, Ascon lightweight crypto, Chinese SM-series (GmSSL), PAKE (SPAKE2/SPAKE2+, OPAQUE), 3GPP/telecom algorithms, and classical/historical reference implementations.

- **[inventory/ae-cryptography-bom-inventory.xlsx](inventory/ae-cryptography-bom-inventory.xlsx)** — Vulnerability-monitoring BOM: the same software expressed as components with CPE/PURL identifiers for matching against vulnerability feeds. Tracks the latest `major.minor` line (`.0` plus latest patch) per component.

## Pattern Validator

- **[ae-pattern-validator/](ae-pattern-validator/)** — Maven-based Java 17 module (Bouncy Castle 1.83, Spring Boot 4.1.0-M4) that validates cryptographic algorithm patterns, X.509 certificates, CMS/PKCS#7 structures, and CycloneDX CBOM files. Generates CycloneDX 1.6 CBOM JSON from certificate and CMS analysis. Registry: 580 algorithm entries + 370 composite entries (TLS, SSH, IPsec, X.509, Kerberos, DNSSEC, SPDM) across 17 files, 755 unique OIDs, full CycloneDX + SPDX coverage; composite YAMLs carry NIST, BSI, and IETF authority overlays per entry (TLS via SP 800-52 Rev 2 + TR-02102-2 v2026-01, SSH via RFC 9142 family + TR-02102-4 v2026-01, IPsec via RFC 8221/8247 + TR-02102-3 v2026-01, Kerberos via RFC 6649/8009/8429 + SP 800-57 Pt 3, DNSSEC via RFC 8624/8945 + SP 800-57 Pt 3). CLI modes: `--cert`, `--cms`, `--cbom`, `--generate-cbom`, `--oid`, pattern instance/template validation. Build: `cd ae-pattern-validator && mvn clean verify`. (NOT YET PUBLISHED; UNDER EVALUATION)

- **[cryptographic-registry-inconsistencies.md](cryptographic-registry-inconsistencies.md)** — Cross-reference of naming ambiguities and inconsistencies between the CycloneDX cryptography registry, the SPDX algorithm list, and this repository's taxonomy. Documents the concrete issues (one numbered section each) and the resolution mechanisms applied in the registry. All CycloneDX and SPDX instance patterns are covered.

- **[management/validator-test-report.md](management/validator-test-report.md)** — Test statistics for the pattern validator: 1535 tests across 20 test classes covering instance validation by taxonomy, template/constraint validation, CycloneDX coverage (patterns and curves), SPDX coverage, composite validation, X.509 certificate analysis, CMS analysis, CBOM validation, CBOM generation, and the documented CLI examples. Registry: 950 entries (580 algorithms + 370 composites), 17 files, 751 unique OIDs.

- **[ae-pattern-validator/src/main/resources/registry/README.md](ae-pattern-validator/src/main/resources/registry/README.md)** — Registry reference: files and entry counts, category and lifecycle distributions, and the full schema documentation (entry types, parameters, OID resolution, authorities, TCG overlay, curve-typed parameters).

## Management

- **[management/content-update-plan.md](management/content-update-plan.md)** — Content consistency, integrity, and synchronisation plan across all repository artefacts.

- **[management/sync-audit-2026-12-08.md](management/sync-audit-2026-12-08.md)** — Staleness audit of all derived content (2026-12-08) and the plan for keeping documentation, registry and tests in sync.

- **[management/nist-transition-revision-2026-12-30.md](management/nist-transition-revision-2026-12-30.md)** — Plan for revising the registry and all documents after NIST replaced its transition schedule on 2026-12-30 (joint USG statement on post-quantum cryptography, NIST status catalogue), including the analysis of whether the registry model captures everything the NIST schema publishes.

- **[management/registry-design-v2.md](management/registry-design-v2.md)** — Architecture decision record for the v2 registry schema (entry types, per-authority assessments, composites).

- **[management/registry-category-taxonomy.md](management/registry-category-taxonomy.md)** — Controlled vocabulary and rationale for the `category:` field (functional taxonomy of algorithm entries).

- **[management/registry-lifecycle-taxonomy.md](management/registry-lifecycle-taxonomy.md)** — Controlled vocabulary and rationale for the `lifecycle:` field (standardisation-process state of algorithm entries).

- **[management/source-citation-audit-2027-01-02.md](management/source-citation-audit-2027-01-02.md)** — Record
  of the source citation audit of 2027-01-02: cited sections and tables checked against the source texts,
  corrected locators, and the statements the sources do not support (open for decision).
- **[management/registry-oid-coverage-audit.md](management/registry-oid-coverage-audit.md)** — Record of the OID coverage audit of 2026-08-05 against the coverage mandate (every algorithm, every OID), with later resolutions.
- **[management/validator-status-severity-proposal-2027-01-02.md](management/validator-status-severity-proposal-2027-01-02.md)** — Proposal
  (implemented 2027-01-02): one verdict classification per status for pattern validation and the certificate, CMS and
  CBOM analysers, a three-valued compliance result, and six decisions to take.

- **[management/spdx-pqc-property-review.md](management/spdx-pqc-property-review.md)** — Review of the SPDX `pqcClass` property proposal and the watch items that would trigger registry work.

- **[management/registry-demo.md](management/registry-demo.md)** — Copy-paste-ready demo commands for the validator CLI, the consistency tooling, and YAML queries on the category and lifecycle taxonomies.

## Grammars

The grammars are fully experimental. An update grammar covering both algorithms and
RNGs is currently under evaluation in the unpublished parts.

- **[grammar/AlgorithmPattern.g4](grammar/AlgorithmPattern.g4)** — ANTLR4 grammar for parsing CycloneDX cryptographic algorithm pattern strings. Handles variable placeholders (`{x}`), required-choice groups (`(a|b)`), optional components (`[x]`), wildcards (`*`), and enumeration brackets (`[v1|v2]`).

- **[grammar/RngPattern.g4](grammar/RngPattern.g4)** — ANTLR4 grammar extending `AlgorithmPattern` with constructs specific to RNG pattern strings: OS API path tokens, function-call notation (`Name()`), and multi-character operator tokens (`+`, `++`, `**`) as used in Xoshiro/Xoroshiro variant identifiers.

## Diagrams

- **[resources/cryptographic-parameters.svg](resources/cryptographic-parameters.svg)** — Cryptographic algorithm parameter taxonomy. §1–§8 general parameters (size, mode, hash, curve, auth, KDF, padding, protocol), §9 PQC internal parameters (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC, pre-hash variants), §10 BSI TR-02102-1 parameter requirements, §11 SP 800-57 key management, plus lightweight and national standards (Ascon, SM9, 3GPP) and hybrid/composite constructions. Each algorithm block lists its parameters in logical order with cross-cutting parameters (`{context}`, `{deterministicSigning}`) duplicated per block for self-contained readability.

- **[resources/random-number-generators.svg](resources/random-number-generators.svg)** — RNG classification: CSPRNG/DRBG (NIST SP 800-90A, accumulator-based, stream-cipher-based), OS entropy APIs, hardware RNG, non-cryptographic PRNGs, and historical/broken algorithms.

## Scripts

- **[sources/nist/README.md](sources/nist/README.md)** — Unmodified snapshot of the NIST status catalogue (`crypto-status.json` and its JSON Schema) behind the Cryptographic Algorithm Transitions page: the reference for the `nist:` postures of the registry.

- **[scripts/generate_diagrams.py](scripts/generate_diagrams.py)** — Generates the SVG diagrams in `resources/` from Python data structures. Replaces the previous draw.io diagrams which did not scale with frequent content changes. Edit the Python data and re-run to regenerate.

- **[scripts/validate_consistency.py](scripts/validate_consistency.py)** — Automated consistency validator that checks (1) family counts vs README claims, (2) OID counts, (3) parameter name coverage between YAML and `cryptographic-parameters.md`, (4) `patternStatus`/`preferredPattern` invariant, (5) status value validity, (6) family-name uniqueness, (7) OID format, (8) test count vs `validator-test-report.md`, (9) cross-authority divergences in the status files (NIST/BSI/CNSA/IETF/CABF), and further checks on schema, vocabularies, OIDs, curve-typed parameters and documentation (retired terms, documented identifiers, counted headings, completeness of this index), the round trip of the NIST postures against the status catalogue snapshot in `sources/nist/`, and the guard against the superseded NIST transition horizon; the complete list is in `main()`. Requires Python 3.10+ with PyYAML. Normally run through `scripts/check.sh`.

- **[scripts/check.sh](scripts/check.sh)** — The single gate before a commit: runs the consistency validator, the autogen freshness check and the locator check, and with `--tests` the validator test suite first. Run it after every content change, and with `--tests` whenever YAML or Java files changed.

- **[scripts/check_locators.py](scripts/check_locators.py)** — Checks that every section, table, appendix and remark cited in a registry `source:` exists in the cited document (part of `check.sh`). The source texts are not in the repository: `--extract` converts the documents in `.downloads/` to text under `.scratch/source-texts/`, `--fetch-rfcs` downloads the cited RFCs. Sources without a text are counted, not failed; superseded blocks under `previous` are not checked.

- **[scripts/generate_status_tables_from_yaml.py](scripts/generate_status_tables_from_yaml.py)** — Regenerates the sections between `AUTOGEN` markers: protocol comparison tables in `cryptographic-protocol-status.md`; decomposition, summary and BSI/NIST tables in `cryptographic-tls-cipher-suites.md`; the category and lifecycle distributions in the registry README; Summary Counts, pattern-type counts and PQC lifecycle counts in `cryptographic-algorithms.md`; Registry Statistics and the tested-pattern appendices in the validator test report; the divergence statistics and tables in `cryptographic-authority-inconsistencies.md`. `--check` reports stale sections without writing.

- **[scripts/autogen_derived.py](scripts/autogen_derived.py)** — Renderers used by the generator above for sections derived from the test sources, the registry, the catalogue rows and the status documents. Not run directly.

- **[scripts/generate_protocol_composites.py](scripts/generate_protocol_composites.py)** — Generates the protocol composite registries (`cr-tls.yaml`, `cr-ssh.yaml`, `cr-ipsec.yaml`, `cr-kerberos.yaml`, `cr-dnssec.yaml`, `cr-spdm.yaml`) from IANA, IETF and DMTF sources with NIST/BSI overlays.

- **[scripts/generate_status_tables.py](scripts/generate_status_tables.py)** — Cross-checks, and on request patches, the NIST/BSI/CNSA cells of `cryptographic-algorithm-status.md` against the registry YAML. Curve-typed postures are resolved through the curve registry; rows whose alternatives do not share one status are reported.

- **[scripts/migrate_note_to_remarks.py](scripts/migrate_note_to_remarks.py)** — One-shot migration (already applied) that renamed entry-level `note:` to `remarks:` in the registry YAMLs; kept for reference.
