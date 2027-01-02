#!/usr/bin/env python3
"""
Renderers for derived documentation sections that mirror another source.

Imported by generate_status_tables_from_yaml.py, which writes the rendered text between AUTOGEN
markers (and compares it in --check mode). Nothing here writes files.

Sources and the sections derived from them:
  - validator test sources (src/test/java)     -> test report Appendix A / B (tested patterns)
  - cr-*.yaml registry                          -> test report Registry Statistics,
                                                   TLS/SSH/IPsec/X.509 decomposition tables and summary
  - cryptographic-algorithms.md catalogue rows  -> its own Summary Counts table
  - the two status documents                    -> divergence statistics of the authority comparison
  - cr-*.yaml registry                          -> improvement candidates per authority (same document)
"""

import re
import textwrap
from collections import Counter
from pathlib import Path

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
MODULE_DIR = REPO_ROOT / "ae-pattern-validator"
REGISTRY_DIR = MODULE_DIR / "src" / "main" / "resources" / "registry"
TEST_DIR = MODULE_DIR / "src" / "test" / "java" / "org" / "metaeffekt" / "crypto" / "pattern"
ALGORITHMS_MD = REPO_ROOT / "cryptographic-algorithms.md"


def load_registry() -> list[dict]:
    """All registry entries, each annotated with the name of its file under `_file`."""
    entries = []
    for path in sorted(REGISTRY_DIR.glob("cr-*.yaml")):
        for entry in yaml.safe_load(path.read_text()).get("entries") or []:
            entry["_file"] = path.name
            entries.append(entry)
    return entries


def _cell(text: str) -> str:
    return "`" + text.replace("|", "\\|") + "`"


# ── Tested patterns (test report Appendix A / B) ──────────────────────────────

# Coverage classes with their own report sections; their patterns are not repeated in the appendices.
APPENDIX_EXCLUDED_TESTS = ("SpdxCoverageTest.java", "CycloneDxCurveCoverageTest.java")

# Appendix sections follow the registry file of the asserted entry.
APPENDIX_SECTIONS = [
    ("cr-symmetric-ciphers.yaml", "Symmetric Ciphers"),
    ("cr-hash-functions.yaml", "Hash Functions and Checksums"),
    ("cr-macs.yaml", "Message Authentication Codes"),
    ("cr-asymmetric.yaml", "Asymmetric Cryptography"),
    ("cr-ecc-curves.yaml", "Elliptic Curves"),
    ("cr-pqc.yaml", "Post-quantum Cryptography"),
    ("cr-kdfs.yaml", "Key Derivation and Password Hashing"),
    ("cr-rngs.yaml", "Random Number Generators"),
    ("cr-cdx.yaml", "CycloneDX-specific Families"),
    ("cr-spdx.yaml", "SPDX-specific Families"),
]

_JAVA_STRING = r'"((?:[^"\\]|\\.)*)"'
_METHOD_RE = re.compile(
    r"^    (?:static\s+)?(?:void|Stream<\w+>)\s+(\w+)\s*\([^)]*\)\s*(?:throws [\w., ]+)?\{", re.M)


def _unescape(text: str) -> str:
    return text.replace('\\"', '"').replace("\\\\", "\\")


def tested_patterns() -> list[tuple[str, str, str]]:
    """(mode, pattern, family) for every pattern a validator test validates with an asserted family.

    Two forms are recognised in the test sources:
      - `Arguments.of("pattern", "Family")` rows of a provider consumed through @MethodSource by a
        test calling `validate(x, ValidationMode.MODE)`;
      - literal `validate("pattern", ValidationMode.MODE)` calls followed by
        `assertEquals("Family", r.getFamilyName())`.
    """
    records = set()
    for path in sorted(TEST_DIR.glob("*.java")):
        if path.name in APPENDIX_EXCLUDED_TESTS:
            continue
        source = path.read_text()
        methods = []
        matches = list(_METHOD_RE.finditer(source))
        for i, m in enumerate(matches):
            end = matches[i + 1].start() if i + 1 < len(matches) else len(source)
            before = source[matches[i - 1].end() if i else 0:m.start()]
            annotations = before[before.rfind("}") + 1:] if "}" in before else before
            methods.append((m.group(1), annotations, source[m.end():end], m.group(0)))

        providers = {}
        for name, _, body, header in methods:
            if "Stream<" not in header:
                continue
            clean = re.sub(r"^\s*//.*$", "", body, flags=re.M)
            providers[name] = [
                (_unescape(m.group(1)), _unescape(m.group(2)))
                for m in re.finditer(r"Arguments\.of\(\s*" + _JAVA_STRING + r"\s*,\s*" + _JAVA_STRING, clean)]

        for name, annotations, body, header in methods:
            if "Stream<" in header:
                continue
            source_ref = re.search(r'@MethodSource\("(\w+)"\)', annotations)
            if source_ref:
                modes = re.findall(r"validate\(\s*\w+\s*,\s*ValidationMode\.(\w+)", body)
                if modes:
                    for pattern, family in providers.get(source_ref.group(1), []):
                        records.add((modes[0], pattern, family))
            calls = list(re.finditer(r"validate\(\s*" + _JAVA_STRING + r"\s*,\s*ValidationMode\.(\w+)", body))
            for i, call in enumerate(calls):
                segment = body[call.end():calls[i + 1].start() if i + 1 < len(calls) else len(body)]
                asserted = re.search(r"assertEquals\(\s*" + _JAVA_STRING + r"\s*,\s*\w+\.getFamilyName\(\)", segment)
                if asserted:
                    records.add((call.group(2), _unescape(call.group(1)), _unescape(asserted.group(1))))
    return sorted(records)


def render_tested_patterns(mode: str, entries: list[dict]) -> str:
    """Appendix body: one counted subsection per registry file with the tested pattern -> entry rows."""
    file_of = {e["id"]: e["_file"] for e in entries}
    by_file: dict[str, set] = {}
    for record_mode, pattern, family in tested_patterns():
        if record_mode == mode:
            by_file.setdefault(file_of.get(family, "?"), set()).add((pattern, family))
    unknown = by_file.pop("?", None)
    if unknown:
        raise SystemExit(f"ERROR: tests assert entries that are not in the registry: {sorted(unknown)}")
    total = sum(len(rows) for rows in by_file.values())
    lines = [f"{total} patterns, extracted from the test sources by `scripts/autogen_derived.py`.", ""]
    for file_name, title in APPENDIX_SECTIONS:
        rows = sorted(by_file.get(file_name, ()))
        if not rows:
            continue
        lines += [f"### {title} ({len(rows)} patterns)", "", "| Pattern | Entry |", "|---------|-------|"]
        lines += [f"| {_cell(pattern)} | `{family}` |" for pattern, family in rows]
        lines.append("")
    return "\n".join(lines).rstrip("\n")


# ── Registry statistics (test report) ─────────────────────────────────────────

ALGORITHM_FILE_ORDER = [
    "cr-symmetric-ciphers.yaml", "cr-hash-functions.yaml", "cr-macs.yaml", "cr-asymmetric.yaml",
    "cr-ecc-curves.yaml", "cr-pqc.yaml", "cr-kdfs.yaml", "cr-rngs.yaml", "cr-cdx.yaml", "cr-spdx.yaml",
]
STATUS_ORDER = ["mandatory", "recommended", "approved", "conditional", "transitional", "pending", "ambiguous",
                "not addressed", "not recommended", "non-approved", "deprecated", "disallowed", "broken"]


def _validation_mode(entry: dict) -> str:
    if "parameters" not in entry:
        return "wildcard"
    return "parameters" if entry["parameters"] else "fixed"


def render_registry_statistics(entries: list[dict]) -> str:
    algorithms = [e for e in entries if e.get("type") == "algorithm"]
    composites = [e for e in entries if e.get("type") == "composite"]
    files = sorted({e["_file"] for e in algorithms}, key=lambda f: (ALGORITHM_FILE_ORDER + [f]).index(f))
    lines = ["Algorithm files:", "",
             "| Registry file | Entries | Parameters defined | Fixed identifiers | Wildcard |",
             "|---------------|:-------:|:------------------:|:-----------------:|:--------:|"]
    totals = Counter()
    for name in files:
        modes = Counter(_validation_mode(e) for e in algorithms if e["_file"] == name)
        n = sum(modes.values())
        lines.append(f"| `{name}` | {n} | {modes['parameters']} | {modes['fixed']} | {modes['wildcard']} |")
        totals.update(modes)
    lines.append(f"| **Total** | **{len(algorithms)}** | **{totals['parameters']}** | **{totals['fixed']}** "
                 f"| **{totals['wildcard']}** |")
    per_file = Counter(e["_file"] for e in composites)
    listing = ", ".join(f"`{name}` {n}" for name, n in sorted(per_file.items(), key=lambda kv: (-kv[1], kv[0])))
    lines += ["", textwrap.fill(f"Composite files ({len(composites)} entries, fixed composite identifiers without a "
                                f"`parameters` field): {listing}.", width=120, break_on_hyphens=False), "",
              "### Entry Validation Modes", "", f"Algorithm entries only ({len(algorithms)}):", "",
              "| Mode | Count | Behaviour |", "|------|:-----:|-----------|",
              f"| Parameters defined | {totals['parameters']} | Parameters validated against controlled vocabulary + "
              f"constraints |",
              f"| Fixed identifiers (`parameters: []`) | {totals['fixed']} | Trailing parameters rejected "
              f"(`EXTRA_SEGMENT`) |",
              f"| Wildcard (no `parameters` field) | {totals['wildcard']} | Any trailing parameters accepted |", "",
              "### Status Distribution", "",
              f"Entry-level NIST posture (`authorities.nist.status`) across the {len(algorithms)} algorithm entries. "
              f"Postures on", "individual parameter values (e.g. key lengths, hash functions) are not counted here.",
              "", "| Status | Count | Examples |", "|--------|:-----:|---------|"]
    by_status: dict[str, list[str]] = {}
    for e in algorithms:
        status = ((e.get("authorities") or {}).get("nist") or {}).get("status")
        by_status.setdefault(status, []).append(e["id"])
    for status in STATUS_ORDER + sorted(s for s in by_status if s and s not in STATUS_ORDER):
        ids = by_status.get(status)
        if ids:
            lines.append(f"| `{status}` | {len(ids)} | {', '.join(ids[:6])} |")
    none = by_status.get(None, [])
    lines.append(f"| no entry-level status | {len(none)} | {', '.join(none[:6])} |")
    deprecated = sum(1 for e in algorithms if e.get("patternStatus") == "deprecated")
    lines += ["", f"In addition, {deprecated} naming-alternative entries (`cdx:`, `spdx:`, no-dash and SECG/X9.62 "
                  f"spellings) carry", "`patternStatus: deprecated` (pattern canonicity — separate from security "
                                    "posture)."]
    return "\n".join(lines)


# ── Composite decomposition (cryptographic-tls-cipher-suites.md §1–§11) ───────

def _components(entry: dict) -> str:
    return " + ".join(f"`{c}`" for c in entry.get("components") or [])


def _iana_value(entry: dict) -> str:
    return ((entry.get("registries") or {}).get("iana") or {}).get("value", "")


def _iana_note(entry: dict) -> str:
    """Notes cell including its leading space; empty when IANA does not recommend the entry."""
    status = ((entry.get("authorities") or {}).get("iana") or {}).get("status")
    return " IANA recommended" if status == "recommended" else ""


def tls12_category(entry: dict) -> str:
    """Key-exchange category of a TLS 1.2 cipher suite, from its IANA name. PSK suites using (EC)DHE
    count as PSK: PSK authentication is their distinguishing characteristic."""
    name = entry["id"]
    if "_PSK_" in name:
        return "psk"
    for prefix, category in (("TLS_ECDHE_", "ecdhe"), ("TLS_ECDH_", "ecdh"), ("TLS_DHE_", "dhe"),
                             ("TLS_DH_", "dhe"), ("TLS_RSA_", "rsa")):
        if name.startswith(prefix):
            return category
    raise SystemExit(f"ERROR: TLS cipher suite without a key-exchange category: {name}")


TLS12_CATEGORIES = [
    ("ecdhe", "ECDHE (ephemeral)"),
    ("ecdh", "Static ECDH (non-ephemeral)"),
    ("dhe", "DHE / Static DH (FFDH)"),
    ("rsa", "RSA Key Transport"),
    ("psk", "PSK (all variants)"),
]


def _is_tls13(entry: dict) -> bool:
    return "1.3" in (entry.get("protocolVersions") or [])


def render_tls13_suites(tls: list[dict]) -> str:
    lines = ["| IANA Value | Cipher Suite | Components | Notes |", "|---|---|---|---|"]
    for e in tls:
        if e["subType"] == "cipherSuite" and _is_tls13(e):
            lines.append(f"| `{_iana_value(e)}` | {e['id']} | {_components(e)} |{_iana_note(e)} |")
    return "\n".join(lines)


def render_tls12_suites(tls: list[dict], category: str) -> str:
    lines = ["| IANA Value | Cipher Suite | Key Exchange | Authentication | Cipher | Hash/PRF |",
             "|---|---|---|---|---|---|"]
    for e in tls:
        if e["subType"] != "cipherSuite" or _is_tls13(e) or tls12_category(e) != category:
            continue
        components = e.get("components") or []
        if len(components) != 4:
            raise SystemExit(f"ERROR: TLS 1.2 cipher suite {e['id']} does not have four components")
        lines.append(f"| `{_iana_value(e)}` | {e['id']} | " + " | ".join(f"`{c}`" for c in components) + " |")
    return "\n".join(lines)


def render_tls_named(tls: list[dict], sub_type: str, column: str) -> str:
    lines = [f"| IANA Value | {column} | Components | Notes |", "|---|---|---|---|"]
    for e in tls:
        if e["subType"] == sub_type:
            lines.append(f"| `{_iana_value(e)}` | {e['id']} | {_components(e)} |{_iana_note(e)} |")
    return "\n".join(lines)


def render_composite_list(entries: list[dict], sub_type: str) -> str:
    lines = ["| Algorithm | Components |", "|---|---|"]
    lines += [f"| {e['id']} | {_components(e)} |" for e in entries if e["subType"] == sub_type]
    return "\n".join(lines)


def render_x509_composites(entries: list[dict]) -> str:
    lines = ["| OID | Name | Components |", "|---|---|---|"]
    lines += [f"| {e.get('oid', '')} | {e['id']} | {_components(e)} |" for e in entries
              if e["subType"] == "compositeSignature"]
    return "\n".join(lines)


def render_composite_summary(entries: list[dict]) -> str:
    composites = [e for e in entries if e.get("type") == "composite"]
    tls = [e for e in composites if e["protocol"] == "TLS"]
    suites = [e for e in tls if e["subType"] == "cipherSuite"]
    sub_types = Counter(e["subType"] for e in tls)
    lines = ["### Entries by Sub-Type", "", "| Sub-type | Count |", "|---|---|"]
    lines += [f"| {s} | {sub_types[s]} |" for s in ("cipherSuite", "supportedGroup", "signatureScheme")]
    lines += [f"| **Total (TLS)** | **{len(tls)}** |", "",
              "### Cipher Suites by Protocol Version", "", "| Protocol Version | Count |", "|---|---|",
              f"| TLS 1.3 | {sum(1 for e in suites if _is_tls13(e))} |",
              f"| TLS 1.2 | {sum(1 for e in suites if not _is_tls13(e))} |", "",
              "### TLS 1.2 Cipher Suites by Key Exchange Category", "", "| Category | Count |", "|---|---|"]
    categories = Counter(tls12_category(e) for e in suites if not _is_tls13(e))
    lines += [f"| {label} | {categories[key]} |" for key, label in TLS12_CATEGORIES]
    lines += ["", "Note: PSK cipher suites using ECDHE or DHE key exchange are counted in the PSK",
              "category since PSK authentication is their distinguishing characteristic.", "",
              "### Cross-Protocol Entry Counts", "", "| Protocol | Sub-type | Count |", "|---|---|---|"]
    seen = []
    for e in composites:
        key = (e["protocol"], e["subType"])
        if key not in seen:
            seen.append(key)
    protocols = []
    for protocol, _ in seen:
        if protocol not in protocols:
            protocols.append(protocol)
    counts = Counter((e["protocol"], e["subType"]) for e in composites)
    for protocol in ["TLS", "SSH", "IPsec", "X.509"] + [p for p in protocols if p not in ("TLS", "SSH", "IPsec",
                                                                                         "X.509")]:
        for key in seen:
            if key[0] == protocol:
                lines.append(f"| {protocol} | {key[1]} | {counts[key]} |")
    lines.append(f"| **Total** | | **{len(composites)}** |")
    return "\n".join(lines)


# ── Catalogue Summary Counts (cryptographic-algorithms.md) ────────────────────

# Category label -> selectors (section number, subsection title or None for "any", crypto-class or None).
# A selector with subsection "" matches rows before the first subsection of the section.
PQ_SIGNATURE_GROUPS = ("Multivariate", "Lattice", "Code-based", "MPC-in-the-Head / symmetric", "Isogeny-based",
                       "NIST Round 3 Signature Finalists and Alternates (broken or not progressed)")
PBE_CLASS = "Password-based encryption"
SUMMARY_SPEC = [
    ("Symmetric block ciphers (approved + legacy, incl. 2TDEA, Magma)", [(1, None, None), (20, None, None)]),
    ("Symmetric stream ciphers (incl. 3GPP: A5, EEA/EIA, MILENAGE, TUAK)", [(2, None, None), (21, None, None)]),
    ("Block cipher modes (inc. AEAD, FPE, tweakable, Ascon-AEAD128)", [(3, None, None)]),
    ("Hash functions and XOFs (incl. SP 800-185 TupleHash/ParallelHash, GOSTR3411)",
     [(4, None, None), (22, None, None)]),
    ("Non-cryptographic checksums", [(23, None, None)]),
    ("Message authentication codes (incl. KMACXOF128/256, GOST MACs)", [(5, None, None)]),
    ("Key Encapsulation and asymmetric Encryption (incl. DLIES)", [(6, "", None), (24, None, None)]),
    ("HPKE ciphersuites (DHKEM variants)", [(9, None, "HPKE KEM")]),
    ("Digital Signatures, stateless (incl. SM9, GOSTR3410)", [(7, "", None)]),
    ("Digital Signatures, stateful", [(8, None, None)]),
    ("Key agreement algorithms (incl. SPAKE2+, OPAQUE-3DH, MLS, SRTP)", [(9, None, "!HPKE KEM")]),
    ("Named elliptic curves and groups", [(10, None, None)]),
    ("Key derivation functions (incl. CatKDF, KeyCombine)", [(11, None, None)]),
    ("Password hashing (incl. Windows)", [(12, None, None), (26, None, None)]),
    ("Password-based encryption frameworks", [(25, None, PBE_CLASS)]),
    ("PKCS / protocol frameworks", [(25, None, "!" + PBE_CLASS)]),
    ("Post-quantum KEMs (lifecycle breakdown below)",
     [(6, "Standardised and selected KEMs", None), (13, "Non-standardised Key Encapsulation", None)]),
    ("Post-quantum signatures (lifecycle breakdown below)",
     [(7, "NIST-standardised post-quantum Signatures", None)] + [(13, g, None) for g in PQ_SIGNATURE_GROUPS]),
    ("NIST SP 800-90A DRBGs", [(14, None, None)]),
    ("Accumulator-based CSPRNGs", [(15, None, None)]),
    ("OS entropy APIs and hardware RNGs", [(16, None, None)]),
    ("Non-cryptographic PRNGs (incl. Xoroshiro)", [(17, None, None)]),
    ("Additional random number generators (ISAAC, ANSI X9.31)", [(27, None, None)]),
    ("Padding / encoding schemes", [(18, None, None)]),
    ("Composite / hybrid constructs (incl. Composite ML-DSA)", [(19, None, None)]),
]


def catalogue_rows() -> list[tuple[int, str, str]]:
    """(section number, subsection title, crypto class) for every `| `id` |` row of the catalogue."""
    rows = []
    section, subsection = None, ""
    for line in ALGORITHMS_MD.read_text().splitlines():
        m = re.match(r"^## (\d+)\. ", line)
        if m:
            section, subsection = int(m.group(1)), ""
            continue
        if line.startswith("## "):
            section = None
            continue
        m = re.match(r"^### (.*)$", line)
        if m:
            subsection = m.group(1).strip()
            continue
        if re.match(r"\|\s*`[^`]+`\s*\|", line):
            if section is None:
                raise SystemExit(f"ERROR: catalogue row outside a numbered section: {line[:60]}")
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)]
            rows.append((section, subsection, cells[3] if len(cells) > 3 else ""))
    return rows


def _selected(row: tuple[int, str, str], selector: tuple) -> bool:
    section, subsection, crypto_class = selector
    if row[0] != section:
        return False
    if subsection is not None and row[1] != subsection:
        return False
    if crypto_class is None:
        return True
    if crypto_class.startswith("!"):
        return not row[2].startswith(crypto_class[1:])
    return row[2].startswith(crypto_class)


def render_summary_counts() -> str:
    rows = catalogue_rows()
    counted = Counter()
    lines = ["| Category | Count |", "|:---|:---|"]
    for label, selectors in SUMMARY_SPEC:
        n = 0
        for i, row in enumerate(rows):
            if any(_selected(row, s) for s in selectors):
                counted[i] += 1
                n += 1
        lines.append(f"| {label} | {n} |")
    problems = [rows[i] for i in range(len(rows)) if counted[i] != 1]
    if problems:
        raise SystemExit("ERROR: catalogue rows not counted exactly once by SUMMARY_SPEC "
                         f"(extend scripts/autogen_derived.py): {sorted(set(problems))[:10]}")
    lines.append(f"| **Total** | **{len(rows)}** |")
    return "\n".join(lines)


def render_pattern_type_counts() -> str:
    """Catalogue rows by the kind of their Pattern cell (parameterised, fixed, none)."""
    counts = Counter()
    pattern_column = None
    for line in ALGORITHMS_MD.read_text().splitlines():
        if not line.startswith("|"):
            pattern_column = None
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)]
        if pattern_column is None:
            pattern_column = cells.index("Pattern") if "Pattern" in cells else -1
            continue
        if pattern_column < 0 or not re.match(r"\|\s*`[^`]+`\s*\|", line):
            continue
        pattern = cells[pattern_column] if pattern_column < len(cells) else ""
        counts["none" if pattern in ("", "—", "-") else "parameterised" if "{" in pattern else "fixed"] += 1
    if sum(counts.values()) != len(catalogue_rows()):
        raise SystemExit("ERROR: catalogue rows without a Pattern column in their table")
    return "\n".join([
        "| Pattern type | Count | Example |", "|:---|:---|:---|",
        f"| Parameterised (`{{placeholder}}`) | {counts['parameterised']} | `AES-{{keyLength}}-{{mode}}`, "
        "`ECDSA-{ellipticCurve}-{hashAlgorithm}` |",
        f"| Fixed name / wildcard (`*`) | {counts['fixed']} | `SHA-256`, `ML-KEM-768`, `FAEST-128s` |",
        f"| No pattern defined | {counts['none']} | `ristretto255`, `decaf448`, `pkcs7`, `pkcs12`, `x509`, `cms`, "
        "`asn1` |",
    ])


# ── Authority divergence statistics (cryptographic-authority-inconsistencies.md) ──

def render_divergence_summary() -> str:
    import validate_consistency as vc

    total, agreeing, divergences = vc.compute_authority_divergence(REPO_ROOT)
    groups = Counter("MAJOR" if d[4] >= 3 else "MEDIUM" if d[4] == 2 else "minor" for d in divergences)

    def share(n: int) -> str:
        return f"{round(100 * n / total)} %" if total else "—"

    return "\n".join([
        f"Total comparable rows across both files: **{total}**", "",
        "| Category | Count | Share |", "|:---|---:|---:|",
        f"| All authorities agree | {agreeing} | {share(agreeing)} |",
        f"| Diverging guidance | {len(divergences)} | {share(len(divergences))} |",
        f"| ↳ MAJOR (tier diff ≥ 3) | {groups['MAJOR']} | {share(groups['MAJOR'])} |",
        f"| ↳ MEDIUM (tier diff = 2) | {groups['MEDIUM']} | {share(groups['MEDIUM'])} |",
        f"| ↳ minor (tier diff = 1) | {groups['minor']} | {share(groups['minor'])} |",
    ])


# Patterns of MAJOR divergence: (key, title, direction, reconciliation). Every MAJOR row belongs to exactly one.
DIVERGENCE_PATTERNS = [
    ("A", "CNSA stricter than the other Authorities", "CNSA stricter",
     "Use the CNSA suite for NSS; NIST/BSI for civilian systems"),
    ("B", "BSI stricter than the other Authorities", "BSI stricter",
     "Follow BSI where TR-02102 compliance is required"),
    ("C", "IETF retains for Protocol Interoperability", "IETF more permissive",
     "NIST/BSI override in regulated environments"),
    ("D", "BSI more permissive than the other Authorities", "BSI more permissive",
     "Plan on the stricter posture; verify against the BSI text"),
    ("E", "NIST stricter than the other Authorities", "NIST stricter",
     "Plan on the NIST schedule where FIPS validation or US federal use applies"),
    ("other", "Other MAJOR Divergences", "mixed", "Review case by case"),
]
_STATUS_DOCUMENTS = {"algo": ("cryptographic-algorithm-status.md", "Algorithm status"),
                     "proto": ("cryptographic-protocol-status.md", "Protocol status")}


def _divergence_rows() -> list[dict]:
    """Diverging rows of the two status documents with their tiers, source section and severity."""
    import validate_consistency as vc

    _, _, divergences = vc.compute_authority_divergence(REPO_ROOT)
    lines = {label: (REPO_ROOT / name).read_text().splitlines() for label, (name, _) in _STATUS_DOCUMENTS.items()}
    rows = []
    for label, line_no, pattern, cells, diff in divergences:
        tiers = {name: vc.normalize_status(cell) for name, cell in cells.items()}
        tiers = {name: tier for name, tier in tiers.items() if tier is not None}
        section = ""
        for line in reversed(lines[label][:line_no]):
            m = re.match(r"^#{2,3} (\d+(?:\.\d+)?)\.? ", line)
            if m:
                section = " §" + m.group(1)
                break
        low, high = min(tiers.values()), max(tiers.values())
        rows.append({
            "label": label, "source": _STATUS_DOCUMENTS[label][1] + section, "pattern": pattern,
            "cells": {name: cells[name] for name in tiers},
            "permissive": {name for name, tier in tiers.items() if tier == low},
            "strict": {name for name, tier in tiers.items() if tier == high},
            "severity": "MAJOR" if diff >= 3 else "MEDIUM" if diff == 2 else "minor",
        })
    return rows


def _divergence_pattern(row: dict) -> str:
    if row["strict"] == {"CNSA"}:
        return "A"
    if row["strict"] == {"BSI"}:
        return "B"
    if row["permissive"] == {"IETF"}:
        return "C"
    if row["permissive"] == {"BSI"}:
        return "D"
    if row["strict"] == {"NIST"}:
        return "E"
    return "other"


def _divergence_table(rows: list[dict]) -> str:
    import validate_consistency as vc

    if not rows:
        return "No rows at present."
    authorities = [name for name in vc.AUTHORITY_NAMES if any(name in row["cells"] for row in rows)]
    lines = ["| Source | Pattern | " + " | ".join(authorities) + " |", "|:---|:---|" + ":---|" * len(authorities)]
    for row in rows:
        lines.append(f"| {row['source']} | {row['pattern']} | "
                     + " | ".join(row["cells"].get(name, "—") for name in authorities) + " |")
    return "\n".join(lines)


def render_divergence_sections() -> dict[str, str]:
    """AUTOGEN sections listing the diverging rows: one per MAJOR pattern, the MEDIUM rows per status
    document, the minor rows counted by direction, and the pattern overview."""
    rows = _divergence_rows()
    major = [row for row in rows if row["severity"] == "MAJOR"]
    by_pattern = {key: [row for row in major if _divergence_pattern(row) == key] for key, *_ in DIVERGENCE_PATTERNS}
    sections = {f"authority-divergence-major-{key.lower()}": _divergence_table(by_pattern[key])
                for key, *_ in DIVERGENCE_PATTERNS}

    overview = ["| Pattern | Direction | MAJOR Rows | Reconciliation |", "|:---|:---|:---:|:---|"]
    for key, title, direction, reconciliation in DIVERGENCE_PATTERNS:
        name = title if key == "other" else f"{key}: {title}"
        overview.append(f"| **{name}** | {direction} | {len(by_pattern[key])} | {reconciliation} |")
    sections["authority-divergence-patterns"] = "\n".join(overview)

    for label in _STATUS_DOCUMENTS:
        sections[f"authority-divergence-medium-{label}"] = _divergence_table(
            [row for row in rows if row["severity"] == "MEDIUM" and row["label"] == label])

    directions = Counter((" + ".join(sorted(row["permissive"])), " + ".join(sorted(row["strict"])))
                         for row in rows if row["severity"] == "minor")
    minor = ["| More permissive | Stricter by one Tier | Rows |", "|:---|:---|---:|"]
    minor += [f"| {permissive} | {strict} | {n} |"
              for (permissive, strict), n in sorted(directions.items(), key=lambda kv: (-kv[1], kv[0]))]
    sections["authority-divergence-minor"] = "\n".join(minor)
    return sections


# ── Improvement candidates per authority (cryptographic-authority-inconsistencies.md) ──

_IMPROVEMENT_AUTHORITIES = [("bsi", "BSI"), ("cnsa", "CNSA"), ("ietf", "IETF"), ("nist", "NIST")]
_AUTHORITY_LABELS = {"bsi": "BSI", "cnsa": "CNSA", "ietf": "IETF", "ietf-ikev2": "IETF (IKEv2)", "nist": "NIST",
                     "iana": "IANA", "tcg": "TCG", "cabf": "CABF"}
_POSITIVE = {"mandatory", "recommended", "approved", "conditional", "transitional"}
_OBJECTING = {"not recommended", "deprecated", "disallowed", "broken"}
# (key, class, what the authority should do, listed per authority)
_IMPROVEMENT_CLASSES = [
    ("ambiguous", "Ambiguous", "State a position on a variant of a mechanism it already covers", True),
    ("pending", "Pending", "Complete the announced inclusion", True),
    ("object", "Silent, another authority objects", "Say explicitly that the object is legacy or not to be used", True),
    ("accept", "Silent, another authority accepts", "Evaluate the object", True),
    ("derived", "Derived", "Address the protocol itself (the registry had to infer the status)", True),
    ("ended", "Period of use ended", "Update or withdraw the entry", True),
    ("none", "Silent, no other verdict", "Nothing urgent; coverage gap only", False),
]


def _authority_objects(entries: list[dict]) -> list[tuple[str, dict]]:
    """Every object of the registry that carries authority blocks: entries and parameter values."""
    objects = []

    def walk(node, label):
        if isinstance(node, dict):
            blocks = node.get("authorities")
            if isinstance(blocks, dict):
                objects.append((label, {k: v for k, v in blocks.items() if isinstance(v, dict)}))
            for key, value in node.items():
                if key not in ("authorities", "previous", "_file"):
                    walk(value, label)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict) and "value" in item and "authorities" in item:
                    walk(item, f"{label} {item['value']}")
                else:
                    walk(item, label)

    for entry in entries:
        walk(entry, str(entry.get("id", "?")))
    return objects


def _improvement_candidates(entries: list[dict]) -> dict[str, list[tuple[str, str, str, str, str]]]:
    """Per authority: (class key, object, recorded, other authorities, source or note). A candidate is a block
    without a verdict (`ambiguous`, `pending`, `not addressed`, or no status), a status the registry had to
    derive, or a recommendation whose period of use has ended."""
    import datetime
    year = datetime.date.today().year
    result = {authority: [] for authority, _ in _IMPROVEMENT_AUTHORITIES}
    for label, blocks in _authority_objects(entries):
        for authority, block in blocks.items():
            if authority not in result:
                continue
            status = block.get("status")
            others = {a: b.get("status") for a, b in blocks.items() if a != authority and b.get("status")}
            objecting = {a: s for a, s in others.items() if s in _OBJECTING}
            accepting = {a: s for a, s in others.items() if s in _POSITIVE}

            def row(key, shown):
                other = "; ".join(f"{_AUTHORITY_LABELS.get(a, a)} {s}" for a, s in sorted(shown.items())) or "—"
                reference = block.get("source") or block.get("note") or "—"
                result[authority].append((key, label, status or "no status", other, reference))

            if status == "ambiguous":
                row("ambiguous", {**objecting, **accepting})
            if status == "pending":
                row("pending", {**objecting, **accepting})
            if status in (None, "not addressed"):
                if objecting:
                    row("object", objecting)
                elif accepting:
                    row("accept", accepting)
                else:
                    row("none", {})
            if block.get("basis") == "derived":
                row("derived", {**objecting, **accepting})
            if status in _POSITIVE and not block.get("phases") or status == "not recommended":
                for field in ("useUpTo", "until"):
                    value = str(block.get(field, ""))[:4]
                    if value.isdigit() and int(value) < year:
                        row("ended", {**objecting, **accepting})
                        break
    return result


def render_improvement_sections(entries: list[dict]) -> dict[str, str]:
    """AUTOGEN sections of the improvement candidates: the count of candidates per class and authority, and
    per authority the candidates of the classes with a clear request."""
    candidates = _improvement_candidates(entries)
    summary = ["| Class | What the Authority should do | " + " | ".join(name for _, name in _IMPROVEMENT_AUTHORITIES) + " |",
               "|:---|:---|" + "---:|" * len(_IMPROVEMENT_AUTHORITIES)]
    for key, title, request, _listed in _IMPROVEMENT_CLASSES:
        counts = [sum(1 for row in candidates[authority] if row[0] == key) for authority, _ in _IMPROVEMENT_AUTHORITIES]
        summary.append(f"| {title} | {request} | " + " | ".join(str(n) for n in counts) + " |")
    sections = {"authority-improvement-summary": "\n".join(summary)}

    order = {key: no for no, (key, _title, _request, listed) in enumerate(_IMPROVEMENT_CLASSES) if listed}
    titles = {key: title for key, title, _request, _listed in _IMPROVEMENT_CLASSES}
    for authority, _name in _IMPROVEMENT_AUTHORITIES:
        rows = sorted((row for row in candidates[authority] if row[0] in order), key=lambda row: order[row[0]])
        if not rows:
            sections[f"authority-improvement-{authority}"] = "No candidates in the listed classes."
            continue
        lines = ["| Class | Object | Recorded | Other Authorities | Source or Note |", "|:---|:---|:---|:---|:---|"]
        lines += [f"| {titles[key]} | `{_cell(label)}` | {recorded} | {other} | {_cell(reference)} |"
                  for key, label, recorded, other, reference in rows]
        sections[f"authority-improvement-{authority}"] = "\n".join(lines)
    return sections
