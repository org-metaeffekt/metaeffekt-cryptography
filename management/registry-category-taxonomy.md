# Registry Category Taxonomy

> [!NOTE]
> Specification of the `category:` field on registry algorithm entries (adopted; every algorithm entry carries
> it and `scripts/validate_consistency.py` checks the vocabulary against this document). The
> field carries a path-valued functional taxonomy aligned with the section
> structure of `cryptographic-algorithms.md`. Companion to `registry-design-v2.md`.

## Purpose

Add a single optional field `category:` to algorithm entries in `cr-*.yaml`. Its
value is a `/`-separated path expressing the algorithm's *function*. Multiple
consumers (Summary Counts table, top-level dashboards, future tooling) derive
their views from this single field via prefix queries.

This is **functional taxonomy only**. Standardisation lineage (Round 2
candidate vs NIST-standardised vs broken vs legacy) is an orthogonal axis and
will be carried by a separate field — see [Deferred Decisions](#deferred-decisions).

## Field Definition

| Field | Type | Cardinality | Vocabulary |
|:---|:---|:---|:---|
| `category` | string (`/`-separated path) | **mandatory** on every algorithm entry, single value | controlled (see [Vocabulary](#vocabulary)) |

Single primary category per entry — no `categories:` list. When an algorithm
could arguably belong to two branches, the deeper path captures the secondary axis
(e.g. AES-GCM is `symmetric/block-cipher/mode/aead`, which a query for either
`symmetric/block-cipher/mode**` or `**/aead` will find). For entries that
genuinely span multiple branches or have no clear standard cryptographic
mapping, see [Sentinel Values](#sentinel-values) below.

Composite entries (`type: composite`) do not carry `category:`. The composite's
function is implicit in its `protocol:` and `subType:` fields.

### Sentinel Values

Two sentinel values keep the `category:` field mandatory and unambiguous as a
*single string field* without introducing a multi-value `categories:` list.
Each addresses a different reason a concrete category cannot be assigned:

#### `category: "unspecific"`

The identifier is *deliberately polysemous* — a single SBOM-naming-authority
identifier that maps to multiple canonical algorithms in *different functional
categories*. The entry is "many things" by design.

| Entry | Polysemy |
|:---|:---|
| `spdx:rsa` | RSAES-OAEP (`asymmetric/encryption`) + RSASSA-PSS / RSASSA-PKCS1 (`asymmetric/signature/stateless`) |
| `spdx:ubi` | Threefish UBI mode (`symmetric/block-cipher/mode`) + Skein hash-construction primitive (`hash/cryptographic`) |

We *know* what these entries are. We *know* their canonical mappings. We
refuse to pick a single primary category because the entry's whole purpose is
being multi-valued.

#### `category: "unknown"`

The identifier has no clear standard cryptographic mapping. SBOM authorities
retain the name for backward compatibility but provide no specification we can
verify against.

| Entry | Reason |
|:---|:---|
| `spdx:dcc` | "SPDX Data Confidentiality Code" — no standard cryptographic definition found |
| `spdx:uffizi` | "SPDX Uffizi cipher" — not in the official SPDX cryptographic-algorithm-list |
| `spdx:uxn` | "SPDX UXN cipher" — not in the official SPDX cryptographic-algorithm-list |

We *don't* know what these are. There's no canonical algorithm to point to.

#### Why two sentinels and not one

The two values support distinct queries:

- **"Show me entries that need follow-up research."** → `category = "unknown"`. Just the genuine gaps; not the deliberately polysemous ones.
- **"Show me entries where my SBOM scanner should fan out to multiple canonical algorithms."** → `category = "unspecific"`. These have known fan-outs; `unknown` entries have nothing to fan out to.
- **"What is the registry's coverage of standard algorithms?"** → annotated entries with concrete categories + `unspecific` (intentional design choice) is *covered*; `unknown` is the addressable gap.

## Vocabulary

The vocabulary is derived from the section structure of
`cryptographic-algorithms.md`. Each branch corresponds to a markdown section
(or a clearly-bounded subsection); each leaf is a category assignable to a
concrete YAML entry.

```
symmetric/
  block-cipher                       # §1  AES, 3DES, Camellia, Magma, ...
  block-cipher/mode                  # §3  generic block-cipher mode-of-operation
  block-cipher/mode/aead             # §3  AEAD modes (GCM, CCM, OCB, Ascon-AEAD128, ...)
  block-cipher/mode/fpe              # §3  format-preserving encryption modes (FF1, FF3-1)
  stream-cipher                      # §2  ChaCha20, Salsa20, RC4, ZUC, SNOW, EEA/EIA, ...

hash/
  cryptographic                      # §4  SHA-2, SHA-3, BLAKE2/3, GOSTR3411, ...
  cryptographic/xof                  # §4  SHAKE, cSHAKE, TupleHashXOF, ParallelHashXOF, Ascon-XOF
  non-cryptographic                  # §23 Adler, CRC, ...

mac                                  # §5  HMAC, AES-CMAC, KMAC, Poly1305, GMAC, ...

asymmetric/
  encryption                         # §6  RSA-OAEP, RSAES-PKCS1, ECIES, DLIES, ...
  kem                                # §6  ML-KEM, HQC, FrodoKEM, NTRU, BIKE, ...
  signature/stateless                # §7  ECDSA, EdDSA, RSA-PSS, ML-DSA, SLH-DSA, FN-DSA, SM2/SM9, GOSTR3410, ...
  signature/stateful                 # §8  LMS, LMS/HSS, XMSS, XMSSMT
  key-agreement                      # §9  ECDH, FFDH, X25519/X448, MQV, SPAKE2+, OPAQUE-3DH, MLS, SRTP

hpke                                 # §6  HPKE ciphersuites (DHKEM-* families)

curve/                               # §10 named elliptic curves and groups — structural families per SP 800-186 §2
  weierstrass                        #     prime Weierstrass: P-192…P-521, W-25519/W-448, Brainpool, secp256k1, SM2, GOST-Weierstrass sets
  binary                             #     binary curves (Koblitz K-*, pseudorandom B-*); deprecated in SP 800-186
  montgomery                         #     Curve25519, Curve448
  edwards                            #     Edwards25519/448, E448, GOST twisted-Edwards sets
  pairing                            #     pairing-friendly curves: BN-P256/638, BLS12-381
  group                              #     prime-order group abstractions: ristretto255, decaf448

kdf                                  # §11 HKDF, SP 800-108, SP 800-56C, ANSI X9.42/X9.63, TLS/IKEv2/SSH PRFs, MGF1, CatKDF, KeyCombine
kdf/password                         # §12 PBKDF1/2, Argon2, scrypt, bcrypt, yescrypt, MSCash
kdf/pbe                              # §11 PBES1/2 (password-based encryption frameworks)

framework                            # §25 PKCS / protocol encoding frameworks (PKCS#1/7/8/12, CMS, ASN.1)

rng/
  drbg                               # §14 SP 800-90A DRBGs (Hash/HMAC/CTR), Dual_EC_DRBG
  csprng                             # §15 Fortuna, Yarrow (accumulator-based)
  csprng/stream-cipher               # §16 ChaCha20-RNG and similar
  os-entropy                         # §16 /dev/urandom, getrandom, BCryptGenRandom, getentropy
  hardware                           # §16 RDRAND, RDSEED, TPM_RNG
  non-crypto                         # §17 MT19937, PCG, LCG, Xoshiro/Xoroshiro, ISAAC, A5/1, A5/2

composite                            # §19 composite-sig, x25519kyber768, p256mlkem768, Composite ML-DSA (LAMPS)
```

### Parameter-level dimensions (not categories)

The category axis classifies what an entry **is**. Some concepts are instead
*dimensions an entry varies over* and are carried by the entry's `parameters:`
structure, not by a category leaf:

| Dimension | Where it lives | Note |
|:---|:---|:---|
| **Padding / encoding** (OAEP, PSS, PKCS1) | `padding` parameter of RSA; and baked into `RSAES-OAEP` / `RSASSA-PSS` identity | §18 documents them for reference; no `padding` category |
| **Block-cipher mode** (incl. tweakable/XTS) | `mode` parameter value of AES/… | §3; no `mode/tweakable` category |
| **Elliptic curve** (domain parameters) | `ellipticCurve` parameter value | *Exception:* curves are heavyweight, cross-referenced named objects (own OIDs, security levels, cited by ECDSA/ECDH/EdDSA/SM2/GOST), so they are **additionally** first-classed as `curve/*` entries — see §10. |

## Query Examples

The Summary Counts table in `cryptographic-algorithms.md` becomes a set of
prefix queries against `category`. The `**` notation means "this prefix or any
deeper path".

| Summary Counts row | Query |
|:---|:---|
| Symmetric block ciphers | `category = symmetric/block-cipher` (exact, excluding `/mode**`) |
| Block cipher modes | `category STARTSWITH symmetric/block-cipher/mode` |
| Symmetric stream ciphers | `category = symmetric/stream-cipher` |
| Hash functions and XOFs | `category STARTSWITH hash/cryptographic` |
| Non-cryptographic checksums | `category = hash/non-cryptographic` |
| MACs | `category = mac` |
| KEM and asymmetric Encryption | `category IN {asymmetric/encryption, asymmetric/kem}` |
| HPKE ciphersuites | `category = hpke` |
| Digital Signatures, stateless | `category = asymmetric/signature/stateless` |
| Digital Signatures, stateful | `category = asymmetric/signature/stateful` |
| Key agreement | `category = asymmetric/key-agreement` |
| Named curves and groups (all) | `category STARTSWITH curve` |
| Binary / pairing / group curves | `category = curve/binary` \| `curve/pairing` \| `curve/group` |
| KDFs (excluding password) | `category = kdf` |
| Password hashing | `category = kdf/password` |
| Password-based encryption | `category = kdf/pbe` |
| PKCS / protocol frameworks | `category = framework` |
| DRBGs | `category = rng/drbg` |
| Accumulator-based CSPRNGs | `category STARTSWITH rng/csprng` |
| OS entropy + hardware RNGs | `category IN {rng/os-entropy, rng/hardware}` |
| Non-cryptographic PRNGs | `category = rng/non-crypto` |
| Padding / encoding | not a category — parameter-level (see above); counted from the catalogue rows of §18 |
| Composite / hybrid | `category = composite` |

PQC-specific Summary rows ("PQC KEMs — standardised", "PQC signatures — Round 2
candidates", etc.) become **compound queries** that combine `category` with the
to-be-defined lifecycle field. Those queries are listed in the lifecycle
companion spec and are not derivable from `category` alone.

## Worked Examples

Illustrative; some ids below are parameterised instances of an entry (`SHA-256`, `ML-KEM-768`) and not entry ids
of their own. Tweakable modes and padding schemes are parameter values and have no category.

```yaml
- id: "AES"
  category: "symmetric/block-cipher"

- id: "AES-GCM"
  category: "symmetric/block-cipher/mode/aead"

- id: "ChaCha20"
  category: "symmetric/stream-cipher"

- id: "SHA-256"
  category: "hash/cryptographic"

- id: "SHAKE-128"
  category: "hash/cryptographic/xof"

- id: "CRC-32"
  category: "hash/non-cryptographic"

- id: "HMAC"
  category: "mac"

- id: "RSA-OAEP"
  category: "asymmetric/encryption"

- id: "ML-KEM-768"
  category: "asymmetric/kem"

- id: "HQC-128"
  category: "asymmetric/kem"

- id: "ECDSA"
  category: "asymmetric/signature/stateless"

- id: "ML-DSA-65"
  category: "asymmetric/signature/stateless"

- id: "LMS"
  category: "asymmetric/signature/stateful"

- id: "ECDH"
  category: "asymmetric/key-agreement"

- id: "P-256"
  category: "curve/weierstrass"

- id: "HKDF"
  category: "kdf"

- id: "Argon2id"
  category: "kdf/password"

- id: "PBES2"
  category: "kdf/pbe"

- id: "CTR_DRBG"
  category: "rng/drbg"

- id: "Fortuna"
  category: "rng/csprng"

- id: "/dev/urandom"
  category: "rng/os-entropy"

- id: "RDRAND"
  category: "rng/hardware"

- id: "MT19937"
  category: "rng/non-crypto"

- id: "x25519mlkem768"
  category: "composite"
```

## Deferred Decisions

These are intentionally not specified here; they belong to separate companion
specs and will be added in follow-up passes.

- **Lifecycle field.** Standardisation lineage (`standardised | selected |
  candidate | broken | …`) is an independent axis. Resolved: specified in
  [`registry-lifecycle-taxonomy.md`](registry-lifecycle-taxonomy.md), including its relationship to the
  per-authority status blocks.
- **§20–§27 historical / legacy mapping.** The markdown's "Additional /
  legacy / historical" sections (§20 legacy block ciphers, §21 eSTREAM
  portfolio, §22 legacy hashes, §24 historical asymmetric, §26 Windows
  password hashing, §27 legacy RNGs) currently group entries by *function +
  legacy-status*. Under this `category` taxonomy alone they dissolve into their
  function categories; the legacy/historical axis would be carried by the
  lifecycle field above. Mapping to be finalised once the lifecycle vocabulary
  is settled.
- **Multi-category support.** Currently single-category per entry. If review
  of the vocabulary surfaces genuinely dual-classifiable algorithms whose
  secondary category isn't capturable via path depth, a `categories: [list]`
  extension can be
  introduced — but the goal is to avoid this.

## Implementation Plan (completed)

Record of the roll-out; steps 1 to 4 are done. The entry and file counts in step 3 are those of the roll-out. Step 5
was resolved differently on 2026-12-08: the Summary Counts table is generated from the catalogue's own rows
(`scripts/autogen_derived.py`), because the catalogue counts rows and the registry counts entries; `check_summary_counts`
(step 6) stays as a cross-check of the total.

1. Add `category:` to the YAML schema documentation (`registry/README.md`).
2. Add `category` field handling to `RegistryEntry.java` (Lombok-derived
   `getCategory()` accessor — single-line change; no Java keyword collision).
3. Annotate the 342 algorithm entries across the 9 algorithm files. Order:
   (a) `cr-symmetric-ciphers.yaml` (78 entries, broadest variety) as the
   pilot; review the assignments before continuing. (b) hash/MAC files. (c)
   asymmetric/PQC. (d) KDF/RNG. (e) cdx/spdx alternatives.
4. Add `check_category_vocabulary` to `validate_consistency.py` — every
   `category:` value must be in the controlled vocabulary; emit drift signals
   when entries gain or lose `category:` annotation.
5. Once all 342 entries are annotated, replace the manually maintained
   Summary Counts table in `cryptographic-algorithms.md` with an `<!--
   AUTOGEN:BEGIN summary-counts -->` block driven by category queries.
6. Retire the interim `check_summary_counts` drift detector or repurpose it
   as a redundant cross-check against the autogenerated table.
