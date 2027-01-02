#!/usr/bin/env python3
"""
Consistency validator for the metaeffekt-cryptography repository.

Checks YAML registry data against README claims, enforces schema invariants,
and detects duplicates, bad OIDs, and status violations.

Usage:
    python3 validate_consistency.py [BASE_DIR]

BASE_DIR defaults to the repository root (one level above scripts/).
Exit code 0 if all checks pass, 1 if any fail.
"""

import os
import re
import sys
from collections import Counter
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("ERROR: PyYAML is required.  pip install pyyaml")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_yaml_files(registry_dir: Path) -> list[tuple[str, dict]]:
    """Return [(filename, parsed_dict), ...] for every cr-*.yaml file."""
    results = []
    for p in sorted(registry_dir.glob("cr-*.yaml")):
        with open(p) as f:
            results.append((p.name, yaml.safe_load(f)))
    return results


def extract_families(yaml_files: list[tuple[str, dict]]) -> list[dict]:
    """Flatten all family/entry records from all files (supports v1 'families' and v2 'entries')."""
    families = []
    for _name, doc in yaml_files:
        entries = doc.get("entries") or doc.get("families") or []
        # Normalize v2 "id" to v1 "family" for backward compat
        for entry in entries:
            if "family" not in entry and "id" in entry:
                entry["family"] = entry["id"]
            # Normalize v2 "authorities.nist.status" to v1 "status"
            if "status" not in entry and "authorities" in entry:
                auths = entry.get("authorities") or {}
                if "nist" in auths and "status" in auths["nist"]:
                    entry["status"] = auths["nist"]["status"]
        families.extend(entries)
    return families


def collect_oids(families: list[dict]) -> set[str]:
    """Collect every unique OID from family, oidMap (string or list values), implicitParameters,
    and parameter values (`oid` plus `oids` lists)."""
    oids: set[str] = set()
    for fam in families:
        if fam.get("oid"):
            oids.add(fam["oid"])
        for v in (fam.get("oidMap") or {}).values():
            # oidMap values are a single OID or a list of OIDs (divergent arcs)
            for o in (v if isinstance(v, list) else [v]):
                oids.add(o)
        for ip in fam.get("implicitParameters") or []:
            if ip.get("oid"):
                oids.add(ip["oid"])
        for param in fam.get("parameters") or []:
            for val in param.get("values") or []:
                if isinstance(val, dict):
                    if val.get("oid"):
                        oids.add(val["oid"])
                    for o in val.get("oids") or []:
                        oids.add(o)
    return oids


OID_RE = re.compile(r"^\d+(\.\d+)+$")
VALID_STATUSES = {"mandatory", "recommended", "not recommended", "approved", "conditional", "transitional", "non-approved", "deprecated", "disallowed", "broken",
                  "pending", "ambiguous", "not addressed"}
# Statuses without a verdict: the authority has announced the object (`pending`), treats the mechanism but
# leaves this variant out of its list (`ambiguous`), or does not mention the object (`not addressed`).
NEUTRAL_STATUSES = {"pending", "ambiguous", "not addressed"}
# Where an authority posture comes from: a named assessment (default), a general rule the authority
# states (e.g. SP 800-131A len(n) < 224), the authority's scope (not on any approved/allowed list), or
# the registry's inference from the authority's statements on the components (`derived`).
VALID_BASIS = {"named", "rule", "scope", "derived"}

# The IANA registry (table) a composite belongs to is derived from its subType (a 1:1
# mapping), not stored on the entry — so `registries.iana` carries only value/references.
IANA_REGISTRY_BY_SUBTYPE = {
    "cipherSuite": "tls-cipher-suites",
    "signatureScheme": "tls-signature-schemes",
    "supportedGroup": "tls-supported-groups",
}


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

def check_family_count(families: list[dict], base: Path) -> bool:
    """Check 1: YAML entry count vs README claims."""
    ok = True
    total = len(families)
    algo_count = sum(1 for f in families if f.get("type", "algorithm") == "algorithm")
    composite_count = total - algo_count

    targets = {
        "registry README": base / "ae-pattern-validator" / "src" / "main" / "resources" / "registry" / "README.md",
        "top-level README": base / "README.md",
        "validator-test-report": base / "management" / "validator-test-report.md",
    }

    for label, path in targets.items():
        if not path.exists():
            print(f"  SKIP  {label}: file not found ({path})")
            continue
        text = path.read_text()
        matched = False

        # Check for total entries count (e.g., "508 total entries")
        m_total = re.search(r"\b(\d+)\s+total\s+entr(?:ies|y)", text)
        if m_total:
            claimed = int(m_total.group(1))
            if claimed == total:
                print(f"  OK    {label}: {claimed} total entries matches YAML")
            else:
                print(f"  FAIL  {label}: claims {claimed} total entries, YAML has {total}")
                ok = False
            matched = True

        # Check for algorithm entries count (e.g., "338 algorithm entries" or "338 algorithm families")
        m_algo = re.search(r"\b(\d+)\s+algorithm\s+(?:entr(?:ies|y)|famil(?:ies|y))", text)
        if m_algo:
            claimed = int(m_algo.group(1))
            if claimed == algo_count:
                print(f"  OK    {label}: {claimed} algorithm entries matches YAML")
            else:
                print(f"  FAIL  {label}: claims {claimed} algorithm entries, YAML has {algo_count}")
                ok = False
            matched = True

        # Fallback: check for generic "N families" (older format)
        if not matched:
            m = re.search(r"\b(\d+)\s+(?:\w+\s+){0,3}famil(?:ies|y)", text)
            if m:
                claimed = int(m.group(1))
                if claimed == algo_count:
                    print(f"  OK    {label}: {claimed} families matches algorithm count")
                elif claimed == total:
                    print(f"  OK    {label}: {claimed} families matches total count")
                else:
                    print(f"  FAIL  {label}: claims {claimed} families, YAML has {algo_count} algorithms / {total} total")
                    ok = False
            else:
                print(f"  SKIP  {label}: no entry count found")

    return ok


def check_oid_count(families: list[dict], base: Path) -> bool:
    """Check 2: unique OID count vs README claims."""
    oids = collect_oids(families)
    count = len(oids)

    readme = base / "ae-pattern-validator" / "src" / "main" / "resources" / "registry" / "README.md"
    if not readme.exists():
        print(f"  SKIP  registry README not found")
        return True

    text = readme.read_text()
    m = re.search(r"\b(\d+)\s+unique\s+OID", text)
    if not m:
        print(f"  SKIP  no OID count found in registry README")
        return True

    claimed = int(m.group(1))
    if claimed == count:
        print(f"  OK    {claimed} unique OIDs matches YAML")
        return True
    else:
        print(f"  FAIL  registry README claims {claimed} unique OIDs, YAML has {count}")
        return False


def check_parameter_name_coverage(families: list[dict], base: Path) -> bool:
    """Check 3: informational comparison of YAML parameter names vs cryptographic-parameters.md placeholders."""
    # Extract parameter names from YAML
    yaml_names: set[str] = set()
    for fam in families:
        for param in fam.get("parameters") or []:
            if param.get("name"):
                yaml_names.add(param["name"])

    # Extract {placeholder} section headings from cryptographic-parameters.md
    params_file = base / "cryptographic-parameters.md"
    if not params_file.exists():
        print(f"  SKIP  cryptographic-parameters.md not found")
        return True

    text = params_file.read_text()
    # Match ### or #### `{name}` headings
    md_names = set(re.findall(r"^#{3,4} `\{([^}]+)\}`", text, re.MULTILINE))

    in_yaml_only = yaml_names - md_names
    in_md_only = md_names - yaml_names

    if in_yaml_only:
        print(f"  INFO  parameter names in YAML but not in cryptographic-parameters.md ({len(in_yaml_only)}):")
        for n in sorted(in_yaml_only):
            print(f"          {n}")
    if in_md_only:
        print(f"  INFO  placeholders in cryptographic-parameters.md but not in YAML ({len(in_md_only)}):")
        for n in sorted(in_md_only):
            print(f"          {n}")
    if not in_yaml_only and not in_md_only:
        print(f"  OK    all {len(yaml_names)} parameter names match between YAML and cryptographic-parameters.md")

    # Informational only — always passes
    return True


def check_deprecated_preferred_invariant(families: list[dict]) -> bool:
    """Check 4: patternStatus='deprecated' requires preferredPattern, and vice versa."""
    ok = True
    for fam in families:
        name = fam.get("family", "<unknown>")
        has_deprecated = fam.get("patternStatus") == "deprecated"
        has_preferred = bool(fam.get("preferredPattern"))

        if has_deprecated and not has_preferred:
            print(f"  FAIL  {name}: patternStatus=deprecated but no preferredPattern")
            ok = False
        if has_preferred and not has_deprecated:
            print(f"  FAIL  {name}: has preferredPattern but patternStatus is not 'deprecated'")
            ok = False

    if ok:
        print(f"  OK    patternStatus/preferredPattern invariant holds for all families")
    return ok


def _extract_authority_statuses(obj: dict) -> list[tuple[str, str]]:
    """Extract (authority_id, status) pairs from an object's authorities map."""
    auths = obj.get("authorities") or {}
    results = []
    for auth_id, auth_data in auths.items():
        if isinstance(auth_data, dict) and "status" in auth_data:
            results.append((auth_id, auth_data["status"]))
    return results


def _check_authority_blocks(label: str, obj: dict) -> list[str]:
    """Qualifier rules for authority blocks: `basis` in VALID_BASIS; `conditional` needs
    a `condition` (composites generated before the field existed state it in `note`);
    `basis: rule` needs a `source`; `basis: derived` needs a `note` naming the components; a status
    without a verdict (NEUTRAL_STATUSES) carries no `term`."""
    problems = []
    for auth_id, data in (obj.get("authorities") or {}).items():
        if not isinstance(data, dict):
            continue
        basis = data.get("basis")
        if basis is not None and basis not in VALID_BASIS:
            problems.append(f"{label} {auth_id}: invalid basis '{basis}' (expected {sorted(VALID_BASIS)})")
        if data.get("status") == "conditional" and not (data.get("condition") or data.get("note") or data.get("source")):
            problems.append(f"{label} {auth_id}: status 'conditional' requires a `condition` (or at least a `note`/`source` stating it)")
        if basis == "rule" and not data.get("source"):
            problems.append(f"{label} {auth_id}: basis 'rule' requires a `source`")
        if basis == "derived" and not data.get("note"):
            problems.append(f"{label} {auth_id}: basis 'derived' requires a `note` naming the components")
        if data.get("status") in NEUTRAL_STATUSES and data.get("term"):
            problems.append(f"{label} {auth_id}: status '{data.get('status')}' states no verdict and carries no `term`")
    return problems


def check_status_values(families: list[dict]) -> bool:
    """Check 5: all authority status fields contain only valid values, and the posture
    qualifiers (`basis`, `condition`, `source`) follow their rules."""
    ok = True
    for fam in families:
        name = fam.get("family", fam.get("id", "<unknown>"))
        problems = _check_authority_blocks(name, fam)
        for param in fam.get("parameters") or []:
            for val in param.get("values") or []:
                if isinstance(val, dict):
                    problems += _check_authority_blocks(f"{name}.{param.get('name')}.{val.get('value')}", val)
        for ip in fam.get("implicitParameters") or []:
            problems += _check_authority_blocks(f"{name} implicitParam {ip.get('name')}", ip)
        for pr in problems:
            print(f"  FAIL  {pr}")
            ok = False

        # Entry-level authority statuses
        for auth_id, status in _extract_authority_statuses(fam):
            if status not in VALID_STATUSES:
                print(f"  FAIL  {name} {auth_id}: invalid status '{status}'")
                ok = False

        # Parameter-value authority statuses
        for param in fam.get("parameters") or []:
            for val in param.get("values") or []:
                if isinstance(val, dict):
                    for auth_id, vs in _extract_authority_statuses(val):
                        if vs not in VALID_STATUSES:
                            print(f"  FAIL  {name}.{param.get('name')}.{val.get('value')} {auth_id}: invalid status '{vs}'")
                            ok = False

        # Implicit parameter authority statuses
        for ip in fam.get("implicitParameters") or []:
            for auth_id, ips in _extract_authority_statuses(ip):
                if ips not in VALID_STATUSES:
                    print(f"  FAIL  {name} implicitParam {ip.get('name')} {auth_id}: invalid status '{ips}'")
                    ok = False

    if ok:
        print(f"  OK    all status values are valid ({', '.join(sorted(VALID_STATUSES))})")
    return ok


def check_composite_schema(families: list[dict]) -> bool:
    """Check that composite-entry fields (description, remarks, references[],
    ietf/ietfIkev2 blocks, bsi.requires) conform to the documented schema.
    Algorithm-level entries are not affected — these checks only apply to
    entries that carry the composite-shape fields.
    """
    ok = True
    valid_ietf_levels = {"must", "must-", "should", "should-not", "may", "must-not"}

    for fam in families:
        name = fam.get("family", fam.get("id", "<unknown>"))

        # remarks: must be a list of strings when present
        remarks = fam.get("remarks")
        if remarks is not None:
            if not isinstance(remarks, list):
                print(f"  FAIL  {name} remarks: must be a list (got {type(remarks).__name__})")
                ok = False
            else:
                for i, r in enumerate(remarks):
                    if not isinstance(r, str):
                        print(f"  FAIL  {name} remarks[{i}]: must be a string (got {type(r).__name__})")
                        ok = False

        # description: string when present
        desc = fam.get("description")
        if desc is not None and not isinstance(desc, str):
            print(f"  FAIL  {name} description: must be a string (got {type(desc).__name__})")
            ok = False

        # iana identity moved under the `registries:` map (fall back to legacy top-level)
        iana = (fam.get("registries") or {}).get("iana") or fam.get("iana") or {}
        # the IANA registry (table) is derived from subType, not stored — so any
        # iana-bearing entry must have a subType with a known IANA registry.
        # (`codePoints` name their registry themselves and need no subType)
        if iana and set(iana) != {"codePoints"} and fam.get("subType") not in IANA_REGISTRY_BY_SUBTYPE:
            print(f"  FAIL  {name}: iana registration but subType {fam.get('subType')!r} has no derivable IANA registry")
            ok = False
        # iana.references[]: each entry must be a {ref[, note]} dict
        refs = iana.get("references")
        if refs is not None:
            if not isinstance(refs, list):
                print(f"  FAIL  {name} iana.references: must be a list")
                ok = False
            else:
                for i, r in enumerate(refs):
                    if not isinstance(r, dict):
                        print(f"  FAIL  {name} iana.references[{i}]: must be a mapping with `ref` field")
                        ok = False
                        continue
                    if "ref" not in r:
                        print(f"  FAIL  {name} iana.references[{i}]: missing required `ref` field")
                        ok = False
                    extra = set(r.keys()) - {"ref", "note"}
                    if extra:
                        print(f"  FAIL  {name} iana.references[{i}]: unexpected key(s) {sorted(extra)}")
                        ok = False

        # ietf and ietf-ikev2: same shape — { term?: enum, status?: derived, source: str }. Migrated
        # into the authorities map; fall back to legacy top-level blocks.
        fam_auths = fam.get("authorities") or {}
        for block_name, legacy_key in (("ietf", "ietf"), ("ietf-ikev2", "ietfIkev2")):
            block = fam_auths.get(block_name) or fam.get(legacy_key)
            if block is None:
                continue
            if not isinstance(block, dict):
                print(f"  FAIL  {name} {block_name}: must be a mapping")
                ok = False
                continue
            if "source" not in block:
                print(f"  FAIL  {name} {block_name}: missing required `source` field")
                ok = False
            level = block.get("term")
            if level is not None and level not in valid_ietf_levels:
                print(f"  FAIL  {name} {block_name}.term: '{level}' not in {sorted(valid_ietf_levels)}")
                ok = False
            if "level" in block:
                print(f"  FAIL  {name} {block_name}: `level` was folded into `term` (decision D10)")
                ok = False

        # authorities.iana carries the IANA "Recommended" column as `term` (Y, N, D) with the derived
        # status ("recommended" / "not recommended" / "deprecated"; checks 5 and 27) plus a source.
        # (The IANA identity — registry/value/references — stays in the top-level iana block.)
        iana_auth = fam_auths.get("iana")
        if iana_auth is not None and not iana_auth.get("source"):
            print(f"  FAIL  {name} authorities.iana: missing `source`")
            ok = False

        # BSI posture migrated into the nested authorities map; fall back to the
        # legacy top-level block for any not-yet-migrated entries.
        bsi = (fam.get("authorities") or {}).get("bsi") or fam.get("bsi") or {}

        # bsi.requires: a single precondition string when present
        requires = bsi.get("requires")
        if requires is not None and not isinstance(requires, str):
            print(f"  FAIL  {name} bsi.requires: must be a string (got {type(requires).__name__})")
            ok = False

        # bsi.useUpTo: string ending in optional "+"
        useUpTo = bsi.get("useUpTo")
        if useUpTo is not None:
            if not isinstance(useUpTo, str):
                print(f"  FAIL  {name} bsi.useUpTo: must be a string (got {type(useUpTo).__name__})")
                ok = False
            elif not re.fullmatch(r"\d{4}\+?", useUpTo):
                print(f"  FAIL  {name} bsi.useUpTo: '{useUpTo}' must be a 4-digit year, optionally suffixed with '+'")
                ok = False

    if ok:
        n_with_remarks = sum(1 for f in families if f.get("remarks"))
        n_with_refs = sum(1 for f in families
                          if ((f.get("registries") or {}).get("iana") or f.get("iana") or {}).get("references"))
        n_with_requires = sum(1 for f in families
                              if ((f.get("authorities") or {}).get("bsi") or f.get("bsi") or {}).get("requires"))
        n_with_ikev2 = sum(1 for f in families
                           if (f.get("authorities") or {}).get("ietf-ikev2") or f.get("ietfIkev2"))
        print(f"  OK    composite schema valid "
              f"(remarks: {n_with_remarks}, iana.references: {n_with_refs}, "
              f"bsi.requires: {n_with_requires}, ietfIkev2: {n_with_ikev2})")
    return ok


def check_duplicate_families(families: list[dict]) -> bool:
    """Check 6: no duplicate family names across all YAML files."""
    names = [f.get("family", "<unknown>") for f in families]
    counts = Counter(names)
    dupes = {n: c for n, c in counts.items() if c > 1}
    if dupes:
        for n, c in sorted(dupes.items()):
            print(f"  FAIL  duplicate family '{n}' appears {c} times")
        return False
    print(f"  OK    all {len(names)} family names are unique")
    return True


def check_oid_format(families: list[dict]) -> bool:
    """Check 7: all OIDs match dotted-decimal format."""
    ok = True
    for fam in families:
        name = fam.get("family", "<unknown>")

        def validate_oid(oid_str: str, context: str):
            nonlocal ok
            if not OID_RE.match(oid_str):
                print(f"  FAIL  {name}: invalid OID format '{oid_str}' ({context})")
                ok = False

        if fam.get("oid"):
            validate_oid(fam["oid"], "family oid")
        for key, val in (fam.get("oidMap") or {}).items():
            for o in (val if isinstance(val, list) else [val]):
                validate_oid(o, f"oidMap[{key}]")
        for ip in fam.get("implicitParameters") or []:
            if ip.get("oid"):
                validate_oid(ip["oid"], f"implicitParam {ip.get('name')}")
        for param in fam.get("parameters") or []:
            for val_entry in param.get("values") or []:
                if isinstance(val_entry, dict):
                    if val_entry.get("oid"):
                        validate_oid(val_entry["oid"], f"param {param.get('name')}.{val_entry.get('value')}")
                    for o in val_entry.get("oids") or []:
                        validate_oid(o, f"param {param.get('name')}.{val_entry.get('value')} oids[]")

    if ok:
        print(f"  OK    all OIDs match dotted-decimal format")
    return ok


# Status severity ladder. Lower index = more permissive; higher = more restrictive.
# Maps the leading symbol (or normalized phrase) to a tier.
# Tier interpretation:
#   0 = ✅ Recommended / MUST / REQUIRED
#   1 = ✓  Approved / SHOULD / Permitted
#   2 = ⚠ / ◯  Conditional / MAY / MUST-
#   3 = 🔜 Transitional / Until <year>
#   4 = ❌ Deprecated / SHOULD NOT / NOT RECOMMENDED / Removed
#   5 = 🚫 Disallowed / MUST NOT / Broken
STATUS_TIER = {
    "✅": 0,  # Recommended / MUST
    "✓": 1,   # Approved / SHOULD
    "⚠": 2,   # Conditional / MUST-
    "◯": 2,   # MAY (IETF "permitted but no preference")
    "🔜": 3,  # Transitional
    "❌": 4,  # Deprecated / SHOULD NOT / NOT RECOMMENDED
    "⊘": 4,   # Not approved (not on the authority's lists; weaker than disallowed)
    "🚫": 5,  # Disallowed / MUST NOT
}

# Words used as fallback when no symbol is present.
STATUS_WORD_TIER = {
    "must not":         5,  # check before "must" so longer prefix wins
    "should not":       4,
    "not recommended":  4,
    "not approved":     4,
    "must":             0,
    "should":           1,
    "may":              2,
    "permitted":        1,
    "recommended":      0,
    "approved":         1,
    "acceptable":       1,
    "conditional":      2,
    "transitional":     3,
    "until":            3,  # "Until 2031", "Until 2035" — time-bounded approval
    "deprecated":       4,
    "removed":          4,
    "not listed":       4,
    "disallowed":       5,
    "broken":           5,
}


def normalize_status(cell: str) -> int | None:
    """Map a status cell (with emoji + words) to a severity tier 0-5, or None if unknown.

    Textual cues that override the leading symbol:
    - "Until <year>" → tier 3 (transitional/time-bounded), even if cell starts with ✅
      (BSI commonly writes "✅ Until 2031" meaning "approved only through 2031")
    - "Conditional" → tier 2, even if cell starts with ✓ or ✅
    """
    s = cell.strip()
    if not s or s == "—" or s == "-":
        return None
    # No verdict: pending, ambiguous, not addressed
    if s.startswith(("⏳", "◌", "— Not addressed")):
        return None
    # Two requirement levels in one cell: the use decides, not the requirement to implement or to validate
    s = re.split(r"<br>Implement:|, validation ", s)[0]
    sl = s.lower()

    # Override cues — these take precedence over the leading symbol
    if "until" in sl:
        return 3
    if "conditional" in sl:
        return 2
    if "transitional" in sl:
        return 3

    # Try leading symbol first
    for sym, tier in STATUS_TIER.items():
        if sym in s:
            return tier
    # Fallback: word match (case-insensitive, longest-prefix-first via insertion order)
    for word, tier in STATUS_WORD_TIER.items():
        if word in sl:
            return tier
    return None


# Authority columns recognised in status tables.
AUTHORITY_NAMES = ("IETF", "NIST", "BSI", "CABF", "CNSA")


def _split_table_row(line: str) -> list[str]:
    """Split a markdown table row by '|', preserving escaped pipes (\\|) inside cells."""
    # Replace escaped pipe with a sentinel that cannot appear in markdown
    PIPE_SENTINEL = "\x00PIPE\x00"
    safe = line.replace("\\|", PIPE_SENTINEL)
    cells = [c.strip().replace(PIPE_SENTINEL, "\\|") for c in safe.split("|")]
    return cells


def parse_authority_tables(text: str) -> list[tuple[int, str, dict]]:
    """Parse markdown tables and return data rows that contain at least 2 authority columns.

    Returns list of (line_number, pattern, {authority_name: cell_text}).
    """
    rows: list[tuple[int, str, dict]] = []
    lines = text.splitlines()

    auth_indices: dict[str, int] = {}
    in_table = False

    for i, line in enumerate(lines, 1):
        if not line.startswith("|"):
            in_table = False
            auth_indices = {}
            continue

        cells = _split_table_row(line)

        # Header row detection: contains at least one authority name as exact cell
        header_authorities = {n: cells.index(n) for n in AUTHORITY_NAMES if n in cells}
        if header_authorities:
            auth_indices = header_authorities
            in_table = True
            continue

        # Skip alignment row
        if in_table and re.match(r"^\|[:\-\s|]+\|\s*$", line):
            continue

        # Data row — only consider rows where we have at least 2 authority columns
        if in_table and len(auth_indices) >= 2:
            # Pattern is in the first column (cells[1] since cells[0] is leading empty)
            pattern = cells[1] if len(cells) > 1 else ""
            auths = {}
            for name, idx in auth_indices.items():
                if idx < len(cells):
                    auths[name] = cells[idx]
            rows.append((i, pattern, auths))

    return rows


def compute_authority_divergence(base: Path) -> tuple[int, int, list]:
    """Rows of the two status documents where at least two authorities state a posture:
    (total rows, rows where all agree on the tier, divergences). A divergence is
    (file label, line number, pattern, {authority: cell}, tier difference).
    Also used by scripts/autogen_derived.py for the generated divergence statistics."""
    files_to_check = [
        ("cryptographic-algorithm-status.md", "algo"),
        ("cryptographic-protocol-status.md", "proto"),
    ]

    total_rows = 0
    same_tier_rows = 0
    divergences: list[tuple[str, int, str, dict, int]] = []
    # (file_label, line_number, pattern, {authority: cell}, max_diff)

    for filename, label in files_to_check:
        md_file = base / filename
        if not md_file.exists():
            continue
        text = md_file.read_text()
        for line_no, pattern, auths in parse_authority_tables(text):
            # Compute tier for each cell that has a known status
            tiers = {}
            for name, cell in auths.items():
                t = normalize_status(cell)
                if t is not None:
                    tiers[name] = t
            if len(tiers) < 2:
                continue
            total_rows += 1
            tier_values = list(tiers.values())
            max_diff = max(tier_values) - min(tier_values)
            if max_diff == 0:
                same_tier_rows += 1
            else:
                divergences.append((label, line_no, pattern, auths, max_diff))
    return total_rows, same_tier_rows, divergences


def check_authority_divergence(base: Path) -> bool:
    """Check 9: detect rows where authority columns (IETF/NIST/BSI/CABF) disagree."""
    total_rows, same_tier_rows, divergences = compute_authority_divergence(base)

    if total_rows == 0:
        print(f"  SKIP  no authority-comparison tables found")
        return True

    print(f"  OK    {same_tier_rows}/{total_rows} rows with all authorities agreeing on tier")
    if divergences:
        print(f"  INFO  {len(divergences)} rows with diverging guidance:")
        # Group by severity for readability
        groups = {"MAJOR": [], "MEDIUM": [], "minor": []}
        for d in divergences:
            diff = d[4]
            if diff >= 3:
                groups["MAJOR"].append(d)
            elif diff == 2:
                groups["MEDIUM"].append(d)
            else:
                groups["minor"].append(d)

        for sev in ("MAJOR", "MEDIUM", "minor"):
            group = groups[sev]
            if not group:
                continue
            print(f"    [{sev}] {len(group)} row(s):")
            for label, line_no, pattern, auths, _ in group[:25]:
                p = pattern if len(pattern) <= 56 else pattern[:53] + "…"
                print(f"      [{label}] L{line_no}  {p}")
                for name in AUTHORITY_NAMES:
                    if name in auths and auths[name] not in ("—", "-", ""):
                        cell = auths[name]
                        c = (cell[:38] + "…") if len(cell) > 39 else cell
                        print(f"             {name:5s}: {c}")
            if len(group) > 25:
                print(f"      ... and {len(group) - 25} more")
    # Informational only
    return True


# ---------------------------------------------------------------------------
# Check 10: heading style (noun-only rule, em-dashes, bracket case)
# ---------------------------------------------------------------------------

# Words that should be lowercase in headings (unless first content word).
# Covers verbs, modals, articles, conjunctions, prepositions, determiners,
# pronouns, adverbs, and common adjectives.  Nouns, gerunds, acronyms, and
# proper nouns are NOT in this set.
_SHOULD_BE_LOWERCASE = frozenset({
    # articles
    "a", "an", "the",
    # conjunctions
    "and", "but", "or", "nor", "yet", "so", "than",
    # prepositions
    "at", "by", "for", "in", "of", "on", "to", "up", "via", "with", "from",
    "per", "across", "around", "between", "during", "through", "into", "onto",
    "about", "after", "before", "over", "under", "until",
    # determiners / pronouns
    "this", "that", "these", "those", "each", "every", "all", "some", "any",
    "it", "its", "they", "them", "their", "we", "us", "our", "you", "your",
    "who", "whom", "whose", "which",
    # verbs / modals / auxiliaries
    "is", "are", "was", "were", "be", "been", "being", "am",
    "has", "have", "had", "having",
    "do", "does", "did", "doing",
    "will", "would", "shall", "should", "can", "could", "may", "might", "must",
    "makes", "made", "enables", "exists", "appears", "provides", "requires",
    "retains", "excludes", "grants", "disallows", "disagree", "disagrees",
    "allows", "used", "compared", "phased",
    # adverbs
    "always", "never", "mostly", "sometimes", "often", "now", "then",
    "more", "most", "less", "very", "too", "also", "only", "even", "just",
    "still", "already", "not", "no",
    # common adjectives (non-noun words that appear in crypto headings)
    "specific", "general", "common", "special",
    "simple", "complex", "good", "bad",
    "historical", "classical", "modern", "legacy",
    "symmetric", "asymmetric", "digital", "quantum", "cryptographic",
    "elliptic", "prime", "composite", "hybrid", "pure",
    "national", "international", "commercial",
    "internal", "external", "additional", "notable",
    "minor", "major", "medium",
    "permissive", "restrictive", "strict",
    "urgent", "critical", "important",
    "invisible", "visible",
    "random", "lightweight",
    "weak", "strong",
    "consolidated", "comparable",
    "miscellaneous",
})


def check_heading_style(base: Path) -> bool:
    """Check 10: heading style — noun-only capitalisation, no em-dashes, bracket case."""
    md_globs = ["*.md", "inventory/*.md", "management/*.md",
                "ae-pattern-validator/*.md", "ae-pattern-validator/src/main/resources/registry/*.md"]
    md_files: list[Path] = []
    for g in md_globs:
        md_files.extend(sorted(base.glob(g)))

    em_dash_issues: list[tuple[str, int, str]] = []
    cap_issues: list[tuple[str, int, str, str]] = []

    for fpath in md_files:
        try:
            lines = fpath.read_text().splitlines()
        except (IOError, UnicodeDecodeError):
            continue
        rel = str(fpath.relative_to(base))
        for i, line in enumerate(lines, 1):
            m = re.match(r"^#{1,6}\s+(.*)", line)
            if not m:
                continue
            heading = m.group(1)

            # ── em-dash check ──
            if "—" in heading:
                em_dash_issues.append((rel, i, heading))

            # ── capitalised-lowercase-word check ──
            # Strip code spans and section-number prefix
            stripped = re.sub(r"`[^`]*`", "", heading)
            stripped = re.sub(r"^\d+(\.\d+)*\.?\s*", "", stripped)

            # ── §9.3 acronym-expansion exception ──
            # Mask out parenthesised content where the word initials align with a
            # preceding (or following) all-uppercase acronym. Inside such a span,
            # capitalisation is preserved by design — don't flag those words.
            def _mask_expansions(text: str) -> str:
                def _word_initials(s: str) -> str:
                    return "".join(w[0].upper() for w in re.findall(r"[A-Za-z]+", s))
                # Pattern A: ACRONYM [version] (Word Word Word)
                def _sub_a(m):
                    acr, exp = m.group(1), m.group(2)
                    initials = _word_initials(exp)
                    # alignment: acronym letters are a subsequence prefix of the initials,
                    # tolerating one extra letter per multi-letter component (e.g. HMAC).
                    if initials.startswith(acr) or acr.startswith(initials):
                        return m.group(0).replace(exp, " " * len(exp))
                    return m.group(0)
                # Allow optional version-style suffix between the acronym and the bracket
                # (e.g. "CNSA 2.0", "TLS 1.3 Support", "TR-02102-1 v2026-01")
                text = re.sub(r"\b([A-Z][A-Z0-9-]{1,})(?:\s+[v0-9][\w.-]*)*\s*\(([^()]+)\)", _sub_a, text)
                # Pattern B: Word Word Word (ACRONYM)  — allow comma between words
                def _sub_b(m):
                    exp, acr = m.group(1), m.group(2)
                    initials = _word_initials(exp)
                    if initials.endswith(acr) or acr.endswith(initials):
                        return " " * len(exp) + m.group(0)[len(exp):]
                    return m.group(0)
                text = re.sub(r"((?:[A-Z][A-Za-z-]+[,;]?\s+){1,6}[A-Z][A-Za-z-]+)\s*\(([A-Z][A-Z0-9-]{1,})\)", _sub_b, text)
                return text

            stripped = _mask_expansions(stripped)

            # Tokenise into word-like sequences with their position in stripped text
            tokens = list(re.finditer(r"[A-Za-z][A-Za-z']*", stripped))
            if not tokens:
                continue

            for j, tok in enumerate(tokens):
                word = tok.group()
                # Skip first content word (always capitalised)
                if j == 0:
                    continue
                # Skip all-uppercase (acronyms)
                if word.isupper():
                    continue
                # Skip words that start lowercase (already OK)
                if word[0].islower():
                    continue
                # Word starts uppercase — check if it should be lowercase
                if word.lower() in _SHOULD_BE_LOWERCASE:
                    cap_issues.append((rel, i, heading, word))

    ok = True

    if em_dash_issues:
        print(f"  WARN  {len(em_dash_issues)} heading(s) contain em-dash (avoid per §9.2):")
        for rel, ln, h in em_dash_issues[:10]:
            print(f"    {rel}:{ln}  {h}")
        if len(em_dash_issues) > 10:
            print(f"    ... and {len(em_dash_issues) - 10} more")
        ok = False

    if cap_issues:
        print(f"  INFO  {len(cap_issues)} heading word(s) may need lowercase (review per §9.1):")
        for rel, ln, h, w in cap_issues[:15]:
            print(f"    {rel}:{ln}  '{w}' in: {h}")
        if len(cap_issues) > 15:
            print(f"    ... and {len(cap_issues) - 15} more")

    if not em_dash_issues and not cap_issues:
        print(f"  OK    no heading style issues detected ({sum(1 for f in md_files for l in f.read_text().splitlines() if l.startswith('#'))} headings scanned)")

    return ok  # em-dash is WARN (fails check); capitalisation is INFO only


def check_test_count(base: Path) -> bool:
    """Check 8: validator-test-report.md total vs per-class sum, vs the README claim, and (when a local
    build exists) vs the surefire per-class counts in ae-pattern-validator/target/surefire-reports."""
    report = base / "management" / "validator-test-report.md"
    if not report.exists():
        print(f"  SKIP  management/validator-test-report.md not found")
        return True

    text = report.read_text()

    # Find the test summary table — rows like "| `ClassName` | 42 | ... |"
    # and the total row "| **Total** | **769** | |"
    # Only parse lines between "## Test Summary" and the next "---" or "##" heading.
    per_class = []
    claimed_total = None
    in_summary = False

    for line in text.splitlines():
        if re.match(r"^##\s+Test Summary", line):
            in_summary = True
            continue
        if in_summary and (re.match(r"^---\s*$", line) or re.match(r"^##\s", line)):
            if per_class or claimed_total is not None:
                break  # end of the summary table
            continue  # skip the "---" right after the heading

        if not in_summary:
            continue

        # Total row
        m_total = re.match(r"\|\s*\*\*Total\*\*\s*\|\s*\*\*(\d+)\*\*", line)
        if m_total:
            claimed_total = int(m_total.group(1))
            continue

        # Per-class row: | `ClassName` | 42 | ... |
        m_row = re.match(r"\|\s*`[^`]+`\s*\|\s*(\d+)\s*\|", line)
        if m_row:
            per_class.append(int(m_row.group(1)))

    if claimed_total is None:
        print(f"  SKIP  no total test count found in validator-test-report.md")
        return True

    computed = sum(per_class)
    ok = True
    if computed == claimed_total:
        print(f"  OK    test total {claimed_total} matches sum of {len(per_class)} per-class counts")
    else:
        print(f"  FAIL  claimed total {claimed_total}, but sum of per-class counts is {computed} ({len(per_class)} classes)")
        ok = False

    # Top-level README claim ("NNN tests across M test classes") must match the report total.
    readme = base / "README.md"
    if readme.exists():
        m = re.search(r"(\d+) tests across (\d+) test classes", readme.read_text())
        if m:
            readme_total, readme_classes = int(m.group(1)), int(m.group(2))
            if readme_total == claimed_total and readme_classes == len(per_class):
                print(f"  OK    README claims {readme_total} tests / {readme_classes} classes — matches report")
            else:
                print(f"  FAIL  README claims {readme_total} tests / {readme_classes} classes, "
                      f"report has {claimed_total} / {len(per_class)}")
                ok = False

    # When the validator has been built locally, the report must match the actual suite
    # (surefire per-class counts). Skipped when no surefire output is present.
    surefire = base / "ae-pattern-validator" / "target" / "surefire-reports"
    if surefire.is_dir():
        actual = {}
        for f in surefire.glob("*.txt"):
            m = re.search(r"Tests run: (\d+)", f.read_text())
            if m:
                actual[f.stem.rsplit(".", 1)[-1]] = int(m.group(1))
        if actual:
            actual_total = sum(actual.values())
            if actual_total == claimed_total and len(actual) == len(per_class):
                print(f"  OK    surefire reports: {actual_total} tests in {len(actual)} classes — matches report")
            else:
                print(f"  FAIL  surefire reports show {actual_total} tests in {len(actual)} classes, "
                      f"report claims {claimed_total} in {len(per_class)} — regenerate the Test Summary table")
                ok = False

        # Stale test evidence: the surefire reports must be newer than every validator source and
        # registry file, otherwise the suite has not been run against the current state.
        module = base / "ae-pattern-validator"
        sources = [p for pattern in ("src/**/*.java", "src/main/resources/registry/*.yaml", "pom.xml")
                   for p in module.glob(pattern)]
        reports = list(surefire.glob("*.txt"))
        if sources and reports:
            newest = max(sources, key=lambda p: p.stat().st_mtime)
            if newest.stat().st_mtime > min(r.stat().st_mtime for r in reports):
                print(f"  FAIL  surefire reports are older than {newest.relative_to(base)} — "
                      f"run scripts/check.sh --tests")
                ok = False
            else:
                print(f"  OK    surefire reports are newer than all {len(sources)} validator sources")
    return ok


CATEGORY_VOCABULARY = {
    # symmetric/
    "symmetric/block-cipher",
    "symmetric/block-cipher/mode",
    "symmetric/block-cipher/mode/aead",
    "symmetric/block-cipher/mode/fpe",
    "symmetric/stream-cipher",
    # hash/
    "hash/cryptographic",
    "hash/cryptographic/xof",
    "hash/non-cryptographic",
    # mac
    "mac",
    # asymmetric/
    "asymmetric/encryption",
    "asymmetric/kem",
    "asymmetric/signature/stateless",
    "asymmetric/signature/stateful",
    "asymmetric/key-agreement",
    # hpke
    "hpke",
    # curve (§10) — structural sub-branches per SP 800-186 §2 (no bare `curve`: every curve fits a sub-family)
    "curve/weierstrass",
    "curve/binary",
    "curve/montgomery",
    "curve/edwards",
    "curve/pairing",
    "curve/group",
    # kdf/
    "kdf",
    "kdf/password",
    "kdf/pbe",
    # framework
    "framework",
    # rng/
    "rng/drbg",
    "rng/csprng",
    "rng/csprng/stream-cipher",
    "rng/os-entropy",
    "rng/hardware",
    "rng/non-crypto",
    # composite
    "composite",
    # sentinel: identifier is genuinely polysemous and maps to multiple
    # canonical algorithms across different categories (e.g. spdx:rsa covers
    # RSAES-OAEP and RSASSA-PSS; spdx:gost covers GOST cipher / signature / hash)
    "unspecific",
    # sentinel: identifier has no clear standard cryptographic mapping
    # (e.g. spdx:dcc, spdx:uffizi, spdx:uxn — SPDX leftovers retained for
    # backward compatibility but without an authoritative specification)
    "unknown",
}


def check_category_vocabulary(families: list[dict]) -> bool:
    """Check 13: every algorithm entry must carry a `category:` whose value is in the
    controlled vocabulary defined in management/registry-category-taxonomy.md.

    Composite entries do not carry `category:` and are skipped. Two sentinel
    values are reserved: `"unspecific"` for polysemous identifiers (umbrella
    aliases that span multiple categories) and `"unknown"` for identifiers
    without a clear standard cryptographic mapping.
    """
    invalid = []
    missing = []
    unspecific = 0
    unknown = 0
    total_algorithms = 0
    for f in families:
        if f.get("type") != "algorithm":
            continue
        total_algorithms += 1
        cat = f.get("category")
        if cat is None or cat == "":
            missing.append(f.get("id"))
            continue
        if cat not in CATEGORY_VOCABULARY:
            invalid.append((f.get("id"), cat))
            continue
        if cat == "unspecific":
            unspecific += 1
        elif cat == "unknown":
            unknown += 1

    if missing:
        print(f"  FAIL  {len(missing)} algorithm entries missing mandatory `category:` field:")
        for entry_id in missing[:20]:
            print(f"          {entry_id!r}")
        if len(missing) > 20:
            print(f"          ... and {len(missing) - 20} more")
        return False

    if invalid:
        print(f"  FAIL  {len(invalid)} algorithm entries carry `category:` values outside the controlled vocabulary:")
        for entry_id, cat in invalid[:20]:
            print(f"          {entry_id!r} -> {cat!r}")
        if len(invalid) > 20:
            print(f"          ... and {len(invalid) - 20} more")
        return False

    print(f"  OK    {total_algorithms}/{total_algorithms} algorithm entries annotated; all values in controlled vocabulary ({unspecific} \"unspecific\", {unknown} \"unknown\")")
    return True


LIFECYCLE_VOCABULARY = {
    "standardised",   # final standard in force (FIPS, ISO, RFC standards track)
    "draft",          # published draft, final pending
    "selected",       # selected by standards body for standardisation, spec pending
    "candidate",      # under active evaluation in a standards process
    "withdrawn",      # formerly standardised, formally withdrawn
    "broken",         # cryptanalytically compromised (terminal state of analysis)
    "legacy",         # established by use, never standardised by a top-tier body
    "unspecific",     # sentinel: spans multiple lifecycle states (umbrella aliases)
    "unknown",        # sentinel: no documented standardisation history
}


def check_lifecycle_vocabulary(families: list[dict]) -> bool:
    """Check 14: every algorithm entry must carry a `lifecycle:` whose value is in the
    controlled vocabulary defined in management/registry-lifecycle-taxonomy.md.

    Composite entries do not carry `lifecycle:` and are skipped. Two sentinel
    values (`"unspecific"`, `"unknown"`) are reserved with the same semantics
    as the category-field sentinels.
    """
    invalid = []
    missing = []
    counts: dict[str, int] = {}
    total_algorithms = 0
    for f in families:
        if f.get("type") != "algorithm":
            continue
        total_algorithms += 1
        lc = f.get("lifecycle")
        if lc is None or lc == "":
            missing.append(f.get("id"))
            continue
        if lc not in LIFECYCLE_VOCABULARY:
            invalid.append((f.get("id"), lc))
            continue
        counts[lc] = counts.get(lc, 0) + 1

    if missing:
        print(f"  FAIL  {len(missing)} algorithm entries missing mandatory `lifecycle:` field:")
        for entry_id in missing[:20]:
            print(f"          {entry_id!r}")
        if len(missing) > 20:
            print(f"          ... and {len(missing) - 20} more")
        return False

    if invalid:
        print(f"  FAIL  {len(invalid)} algorithm entries carry `lifecycle:` values outside the controlled vocabulary:")
        for entry_id, lc in invalid[:20]:
            print(f"          {entry_id!r} -> {lc!r}")
        if len(invalid) > 20:
            print(f"          ... and {len(invalid) - 20} more")
        return False

    summary = ", ".join(f"{n} {lc!r}" for lc, n in sorted(counts.items(), key=lambda kv: -kv[1]))
    print(f"  OK    {total_algorithms}/{total_algorithms} algorithm entries annotated; {summary}")
    return True


def check_summary_counts(base: Path) -> bool:
    """Check 12: cryptographic-algorithms.md Summary Counts table — recompute the
    grand total by counting `| `id` |` rows across all sections and compare
    against the documented `**~NNN**` total.

    The 27 individual category rows aren't validated mechanically (the YAML
    schema doesn't yet carry a `category:` field), but the *total* is — that's
    the figure that drifts most often when entries are added.

    Tolerance: documented total uses a `~` prefix; absolute drift > 5 fails,
    drift 1-5 reports INFO (acceptable rounding/sub-categorisation slack).
    """
    md = base / "cryptographic-algorithms.md"
    if not md.exists():
        print(f"  SKIP  cryptographic-algorithms.md not found")
        return True

    text = md.read_text()

    # Documented total — match `| **Total** | **~425** |` or `| **Total** | **425** |`
    m = re.search(r"\|\s*\*\*Total\*\*\s*\|\s*\*\*~?(\d+)\*\*\s*\|", text)
    if not m:
        print(f"  SKIP  no Summary Counts total row found")
        return True
    documented = int(m.group(1))

    # Count `| `id` | Name | ... |` rows across the whole document. The leading
    # `| \`<id>\` |` pattern is unique to entry rows in this file.
    rows = [l for l in text.splitlines() if re.match(r"\|\s*`[^`]+`\s*\|", l)]
    computed = len(rows)

    drift = abs(documented - computed)
    if drift == 0:
        print(f"  OK    Summary Counts total {documented} matches {computed} `| `id` |` rows")
        return True
    if drift <= 5:
        print(f"  INFO  Summary Counts documented ~{documented}, computed {computed} (drift {drift}, within ±5 tolerance)")
        return True
    print(f"  FAIL  Summary Counts documented ~{documented}, computed {computed} (drift {drift} > 5; refresh the table)")
    return False


# Markdown OIDs that legitimately have no YAML family-OID backing — contextual
# references in cryptographic-algorithms.md (cited in a description or as a
# scheme/curve identifier), not registry family OIDs. Each was verified against
# an authoritative source during the 2026-06 OID sweep. Any catalogue OID that
# is neither in the YAML registry nor on this allowlist is treated as an error —
# this is the guard that would have caught the fabricated ffdhe 1.3.101.100-104
# OIDs (since corrected).
MARKDOWN_ONLY_OID_ALLOWLIST = {
    "1.3.6.1.4.1.1722.12.2.1.8": "BLAKE2b-256 (RFC 7693 arc)",
    "1.3.6.1.4.1.1722.12.2.2.8": "BLAKE2s-256 (RFC 7693 arc)",
    "1.3.9999.0.1":              "X25519+ML-KEM-768 hybrid (experimental draft arc)",
    "1.2.840.113549.1.12":       "PKCS#12 / PFX (RFC 7292)",
    "1.2.840.113549.1.9.16":     "CMS / S-MIME id-smime (RFC 5652)",
    "1.3.6.1.5.5.7.6":           "PKIX id-alg arc parent for composite sigs (leaves .37-.54 are YAML-backed)",
}

CATALOGUE_OID_RE = re.compile(r"\b\d+(?:\.\d+){3,}\b")


# SPDX identifiers that publish an `oid:` field upstream, mapped to that OID.
# Check 16 reconciles each against the canonical family our spdx: alias points
# at (via preferredPattern): the SPDX-declared OID must equal that family's
# registry OID. This is the OID-keyed guard that would have caught the historical
# spdx:gost mis-mapping — the upstream SPDX entry's id is gostr3412-2015 (Magma,
# OID 1.2.643.7.1.1.5.1), but the alias pointed at GOST-28147 (OID 1.2.643.2.2.21).
# Matching on the OID (which both sides publish) rather than the name/filename
# makes the contradiction unmissable. Captured from upstream during registry
# resync; extend as more OID-bearing SPDX identifiers are tracked.
SPDX_ENTRY_OIDS = {
    "gostr3412-2015": "1.2.643.7.1.1.5.1",  # Magma (GOST R 34.12-2015; RFC 8891)
}


def preferred_pattern_targets(pattern: str) -> list[str]:
    """Extract the canonical family ids named in a preferredPattern string.

    Splits on ' or ' and trims each candidate to its leading family token,
    cutting at the first '[' (parameter notation) or whitespace while preserving
    internal '-' (e.g. "GOST-28147[-{mode}]" -> "GOST-28147", "Magma" -> "Magma").
    """
    if not pattern:
        return []
    targets = []
    for candidate in re.split(r"\s+or\s+", pattern):
        token = re.split(r"[\[\s]", candidate.strip(), maxsplit=1)[0]
        if token:
            targets.append(token)
    return targets


def check_markdown_only_oids(families: list[dict], base: Path) -> bool:
    """Check 15: every OID in cryptographic-algorithms.md must be backed by the
    YAML registry (collect_oids) or be on MARKDOWN_ONLY_OID_ALLOWLIST.

    Guards against fabricated/confabulated OIDs entering the catalogue without
    single-source-of-truth backing.
    """
    md = base / "cryptographic-algorithms.md"
    if not md.exists():
        print("  SKIP  cryptographic-algorithms.md not found")
        return True
    md_oids = set(CATALOGUE_OID_RE.findall(md.read_text()))
    yaml_oids = collect_oids(families)
    markdown_only = md_oids - yaml_oids
    unexpected = sorted(markdown_only - set(MARKDOWN_ONLY_OID_ALLOWLIST))
    stale = sorted(set(MARKDOWN_ONLY_OID_ALLOWLIST) - markdown_only)

    ok = True
    if unexpected:
        ok = False
        print(f"  FAIL  {len(unexpected)} catalogue OID(s) absent from the YAML registry and not allowlisted")
        print( "        (verify against an authoritative source, then add to YAML or MARKDOWN_ONLY_OID_ALLOWLIST):")
        for o in unexpected:
            print(f"          {o}")
    if stale:
        print(f"  INFO  {len(stale)} allowlisted OID(s) no longer in the catalogue (allowlist can be trimmed):")
        for o in stale:
            print(f"          {o}  ({MARKDOWN_ONLY_OID_ALLOWLIST[o]})")
    if ok and not stale:
        print(f"  OK    all catalogue OIDs YAML-backed or allowlisted ({len(MARKDOWN_ONLY_OID_ALLOWLIST)} verified contextual refs)")
    elif ok:
        print(f"  OK    no un-backed catalogue OIDs (allowlist: {len(MARKDOWN_ONLY_OID_ALLOWLIST)})")
    return ok


def check_spdx_oid_consistency(families: list[dict]) -> bool:
    """Check 16: every SPDX identifier that publishes an OID upstream
    (SPDX_ENTRY_OIDS) must map — through its spdx: alias's preferredPattern — to
    a canonical family whose registry OID equals the SPDX-declared OID.

    OID-keyed reconciliation, independent of name/filename. Guards against alias
    mis-mappings: the historical spdx:gost pointed at GOST-28147 (OID
    1.2.643.2.2.21), yet the SPDX entry's id/OID belong to Magma
    (1.2.643.7.1.1.5.1) — this check fails the moment an alias's OID and its
    preferredPattern target disagree.
    """
    by_id = {f.get("id"): f for f in families if f.get("id")}
    family_oid = {fid: f["oid"] for fid, f in by_id.items() if f.get("oid")}

    failures = []
    checked = 0
    for spdx_id, expected_oid in sorted(SPDX_ENTRY_OIDS.items()):
        alias = by_id.get(f"spdx:{spdx_id}")
        if alias is None:
            failures.append(f"{spdx_id}: no 'spdx:{spdx_id}' alias entry in the registry")
            continue
        targets = preferred_pattern_targets(alias.get("preferredPattern"))
        target_oids = {family_oid[t] for t in targets if t in family_oid}
        if not target_oids:
            failures.append(
                f"{spdx_id}: preferredPattern targets {targets} name no OID-bearing "
                f"canonical family — cannot reconcile SPDX OID {expected_oid}")
            continue
        if expected_oid not in target_oids:
            failures.append(
                f"{spdx_id}: SPDX-declared OID {expected_oid} does not match the OID(s) of its "
                f"preferredPattern target(s) {targets} -> {sorted(target_oids)}")
            continue
        checked += 1

    if failures:
        print(f"  FAIL  {len(failures)} SPDX id/OID reconciliation issue(s):")
        for msg in failures:
            print(f"          {msg}")
        return False
    print(f"  OK    {checked}/{len(SPDX_ENTRY_OIDS)} OID-bearing SPDX identifier(s) "
          f"reconcile with their mapped family OID")
    return True


# `tcg.mnemonicId` prefix -> derived section. The section is NOT stored on the overlay: it is
# derived from the primary (TCG_) mnemonic prefix, a spec invariant of the TCG Algorithm
# Registry v2.0 (2025-07-28), where each constant-definition table owns a distinct prefix. The
# `algorithm` (TCG_ALG_ID) and `ecc-curve` (TCG_ECC_CURVE) tables also carry the legacy TPM_
# names (recorded as `legacyMnemonicId`, still used by the TPM 2.0 Library Spec and SPDM
# DSP0274); the PQC parameter-set tables are TCG-native only.
TCG_PREFIX_SECTION = {
    "TCG_ALG_": "algorithm",
    "TCG_ECC_": "ecc-curve",
    "TCG_MLKEM_": "mlkem-parameter-set",
    "TCG_MLDSA_": "mldsa-parameter-set",
    "TCG_SLHDSA_": "slhdsa-parameter-set",
}
# parameter-set sections: the same identifier is legitimately referenced by multiple
# algorithms (e.g. TCG_MLDSA_44 on both ML-DSA and HashML-DSA), so identifiers/values are
# checked for consistency, not uniqueness.
TCG_SHARED_SECTIONS = {"mlkem-parameter-set", "mldsa-parameter-set", "slhdsa-parameter-set"}


def _tcg_section(mnemonic_id: str) -> str | None:
    """Derive the TCG registry section from a primary (TCG_) mnemonic prefix, or None if the
    prefix is not recognized."""
    if not mnemonic_id:
        return None
    for pfx, sec in TCG_PREFIX_SECTION.items():
        if mnemonic_id.startswith(pfx):
            return sec
    return None
TCG_VALUE_RE = re.compile(r"^0x[0-9A-Fa-f]{4}$")
TCG_POSTURE_STATUSES = {"deprecated", "approved"}  # Legacy -> deprecated, Standard -> approved


def check_tcg_integrity(families: list[dict]) -> bool:
    """Check 17: TCG Algorithm Registry (`tcg:`) overlay + `authorities.tcg` integrity.

    Guards the two-layer TCG model against drift:
      - overlay carries identity only: `mnemonicId` with a recognized TCG_ prefix
        (the section is derived from it), `numericId` a 16-bit hex (0xXXXX); optional
        `legacyMnemonicId` is the legacy TPM_ name of a TCG_ mnemonic;
        `classification` must NOT appear (posture lives in authorities.tcg).
      - identity sections: each (section, mnemonicId)/(section, numericId) unique;
        parameter-set sections: shared mnemonicIds must map consistently.
      - `authorities.tcg.status` is a valid TCG posture (deprecated | approved)
        with a `source`; no posture without a co-located identity overlay.
    """
    errors: list[str] = []
    overlays: list[tuple[str, dict]] = []
    postures: list[tuple[str, dict]] = []

    def visit(node: dict, loc: str):
        if not isinstance(node, dict):
            return
        # tcg *identity* overlay moved under the `registries:` map (fall back to legacy top-level)
        tcg_id = (node.get("registries") or {}).get("tcg") or node.get("tcg")
        if isinstance(tcg_id, dict):
            overlays.append((loc, tcg_id))
        # tcg *posture* stays under authorities
        auths = node.get("authorities") or {}
        if isinstance(auths, dict) and isinstance(auths.get("tcg"), dict):
            postures.append((loc, auths["tcg"]))

    for fam in families:
        fid = fam.get("id") or fam.get("family")
        visit(fam, fid)
        for ip in fam.get("implicitParameters") or []:
            visit(ip, f"{fid}/implicit:{ip.get('name')}")
        for param in fam.get("parameters") or []:
            for val in param.get("values") or []:
                if isinstance(val, dict):
                    visit(val, f"{fid}/{param.get('name')}={val.get('value')}")

    seen_ident: dict[tuple, tuple] = {}   # (reg, ident) -> (value, loc)
    seen_value: dict[tuple, tuple] = {}   # (reg, value) -> (ident, loc)
    for loc, tcg in overlays:
        ident, val = tcg.get("mnemonicId"), tcg.get("numericId")
        reg = _tcg_section(ident)
        if not ident:
            errors.append(f"{loc}: tcg.mnemonicId missing")
        elif reg is None:
            errors.append(f"{loc}: mnemonicId {ident!r} has no recognized TCG_ prefix "
                          f"(one of {sorted(TCG_PREFIX_SECTION)})")
        alias = tcg.get("legacyMnemonicId")
        if alias and ident and ident.startswith("TCG_"):
            exp = ident.replace("TCG_ALG_", "TPM_ALG_").replace("TCG_ECC_", "TPM_ECC_")
            if alias != exp:
                errors.append(f"{loc}: legacyMnemonicId {alias!r} should be the legacy TPM_ form {exp!r}")
        if not val or not TCG_VALUE_RE.match(str(val)):
            errors.append(f"{loc}: tcg.numericId {val!r} is not a 16-bit hex value (0xXXXX)")
        if "classification" in tcg:
            errors.append(f"{loc}: tcg.classification must live in authorities.tcg, not the identity overlay")
        shared = reg in TCG_SHARED_SECTIONS
        if ident is not None:
            k = (reg, ident)
            if k in seen_ident:
                prev_val, prev_loc = seen_ident[k]
                if shared:
                    if prev_val != val:
                        errors.append(f"inconsistent numericId for shared mnemonicId {ident!r} ({reg}): "
                                      f"{val!r} at {loc} vs {prev_val!r} at {prev_loc}")
                else:
                    errors.append(f"duplicate tcg mnemonicId {ident!r} ({reg}) at {loc} and {prev_loc}")
            else:
                seen_ident[k] = (val, loc)
        if val is not None and TCG_VALUE_RE.match(str(val)):
            vk = (reg, str(val))
            if vk in seen_value:
                prev_ident, prev_loc = seen_value[vk]
                if shared:
                    if prev_ident != ident:
                        errors.append(f"inconsistent mnemonicId for shared numericId {val!r} ({reg}): "
                                      f"{ident!r} at {loc} vs {prev_ident!r} at {prev_loc}")
                else:
                    errors.append(f"duplicate tcg numericId {val!r} ({reg}) at {loc} and {prev_loc}")
            else:
                seen_value[vk] = (ident, loc)

    overlay_locs = {loc for loc, _ in overlays}
    for loc, tcgauth in postures:
        st = tcgauth.get("status")
        if st not in TCG_POSTURE_STATUSES:
            errors.append(f"{loc}: authorities.tcg.status {st!r} not a valid TCG posture "
                          f"{sorted(TCG_POSTURE_STATUSES)} (Legacy->deprecated, Standard->approved)")
        if not tcgauth.get("source"):
            errors.append(f"{loc}: authorities.tcg missing `source` (classification provenance)")
        if loc not in overlay_locs:
            errors.append(f"{loc}: authorities.tcg posture without a co-located tcg identity overlay")

    if errors:
        print(f"  FAIL  {len(errors)} TCG integrity problem(s):")
        for e in errors[:25]:
            print(f"          {e}")
        if len(errors) > 25:
            print(f"          ... and {len(errors) - 25} more")
        return False

    depr = sum(1 for _, a in postures if a.get("status") == "deprecated")
    appr = sum(1 for _, a in postures if a.get("status") == "approved")
    print(f"  OK    {len(overlays)} tcg identifiers ({len(seen_value)} unique values across "
          f"{len(set(TCG_PREFIX_SECTION.values()))} sections); {len(postures)} authority postures "
          f"({appr} approved, {depr} deprecated) — all valid")
    return True


def _doc_vocabulary(base: Path) -> set:
    """Extract the controlled category vocabulary from registry-category-taxonomy.md:
    the leaves of the Vocabulary tree plus the two documented sentinel values."""
    doc = (base / "management" / "registry-category-taxonomy.md").read_text()
    tree = re.search(r"## Vocabulary.*?```\n(.*?)```", doc, re.S).group(1)
    leaves = set()
    branch = ""
    for line in tree.splitlines():
        raw = line.split("#")[0].rstrip()
        tok = raw.strip()
        if not tok:
            continue
        if tok.endswith("/"):
            branch = tok
            continue
        leaves.add((branch + tok) if (len(raw) - len(raw.lstrip())) > 0 else tok)
    sentinels = set(re.findall(r'category:\s*"(unspecific|unknown)"', doc))
    return leaves | sentinels


def check_category_vocab_matches_doc(families: list[dict], base: Path) -> bool:
    """Check 18: the validator's CATEGORY_VOCABULARY must equal the vocabulary defined
    in registry-category-taxonomy.md (tree leaves + sentinels). Guards the two
    hand-maintained copies against drift, and flags any unused vocabulary (INFO)."""
    doc_vocab = _doc_vocabulary(base)
    if doc_vocab != CATEGORY_VOCABULARY:
        print("  FAIL  CATEGORY_VOCABULARY (validator) vs taxonomy-doc vocabulary mismatch:")
        only_v = sorted(CATEGORY_VOCABULARY - doc_vocab)
        only_d = sorted(doc_vocab - CATEGORY_VOCABULARY)
        if only_v:
            print(f"          in validator, not documented: {only_v}")
        if only_d:
            print(f"          documented, not in validator: {only_d}")
        return False
    used = {f.get("category") for f in families if f.get("category")}
    unused = sorted(CATEGORY_VOCABULARY - used)
    if unused:
        print(f"  INFO  {len(unused)} vocabulary value(s) reserved but unused by any entry: {unused}")
    print(f"  OK    CATEGORY_VOCABULARY ({len(CATEGORY_VOCABULARY)}) matches the taxonomy-doc vocabulary")
    return True


# category top-level -> keyword that must appear in the `## Taxonomy` ASCII tree
ASCII_TREE_KEYWORDS = {
    "symmetric": "Symmetric", "hash": "Hash", "mac": "MAC", "asymmetric": "asymmetric",
    "hpke": "HPKE", "curve": "Curves", "kdf": "KDF", "framework": "Framework",
    "rng": "Random Number", "composite": "Composite",
}


def check_ascii_taxonomy_coverage(families: list[dict], base: Path) -> bool:
    """Check 19: every category top-level actually in use must be represented in the
    `## Taxonomy` ASCII tree of cryptographic-algorithms.md — guards the hand-maintained
    overview against silently dropping a whole category (as happened with framework/hpke/composite)."""
    md = base / "cryptographic-algorithms.md"
    if not md.exists():
        print("  SKIP  cryptographic-algorithms.md not found")
        return True
    m = re.search(r"## Taxonomy.*?```(.*?)```", md.read_text(), re.S)
    if not m:
        print("  SKIP  no `## Taxonomy` tree found")
        return True
    tree = m.group(1).lower()
    tops = {c.split("/")[0] for f in families for c in [f.get("category")]
            if c and c not in ("unspecific", "unknown")}
    missing = []
    for t in sorted(tops):
        kw = ASCII_TREE_KEYWORDS.get(t)
        if kw is None:
            missing.append(f"{t} (no keyword mapping — add to ASCII_TREE_KEYWORDS + the tree)")
        elif kw.lower() not in tree:
            missing.append(f"{t} (expected '{kw}' in the tree)")
    if missing:
        print("  FAIL  category top-levels not represented in the `## Taxonomy` ASCII tree:")
        for m2 in missing:
            print(f"          {m2}")
        return False
    print(f"  OK    all {len(tops)} category top-levels represented in the `## Taxonomy` ASCII tree")
    return True


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _value_oids(v: dict) -> list[str]:
    out = []
    if v.get("oid"):
        out.append(v["oid"])
    out.extend(v.get("oids") or [])
    return out


def check_curve_oid_duplication(families: list[dict]) -> bool:
    """Check 20: `ellipticCurve` parameters versus the curve registry.

    Curve OIDs have exactly one home: the `curve/*` entries (cr-ecc-curves.yaml). Every
    algorithm `ellipticCurve` parameter must therefore be `type: "curve"` (resolved against
    the curve registry by the validator) and may carry inline `values` only as local
    extension names or posture overrides — never OIDs. Each inline name must resolve to a
    curve entry, alias or umbrella value, or be an algorithm-local extension name whose OID
    the entry carries on its own `oidMap` (e.g. ECDH `X25519`).

      FAIL  curve-typed parameter without `curveCategories` (compatibility must be declared),
            or with a value that is not a curve/* category, or a `curves` entry that is no curve
      FAIL  curve-typed value carrying `oid`/`oids`
      FAIL  inline name that neither resolves to a curve nor is an oidMap key of the entry
      FAIL  inline override naming a curve outside the parameter's compatibility set
      FAIL  `ellipticCurve` parameter still enumerated (not `type: curve`) outside the
            allow-list of entries whose values are algorithm names rather than curves
      FAIL  (legacy duplication guard) enumerated value OID differing from the curve entry
    """
    enumerated_ok = {"EdDSA", "cdx:Ed"}   # values are Ed25519/Ed448 instances, not curve names

    curve_names: dict[str, set[str]] = {}
    curve_cat: dict[str, str] = {}      # lower-cased name -> curve/* category (redirects resolve to their target)
    redirect: dict[str, str] = {}
    for fam in families:
        if not str(fam.get("category", "")).startswith("curve"):
            continue
        if fam.get("patternStatus") == "deprecated" and fam.get("preferredPattern"):
            redirect[fam["id"].lower()] = str(fam["preferredPattern"]).lower()
        prefix0 = "-".join(fam.get("prefix") or [fam["id"]])
        for n in [fam["id"]] + ["-".join(a) for a in fam.get("aliases") or []]:
            curve_cat[n.lower()] = fam["category"]
        for p0 in fam.get("parameters") or []:
            for v in p0.get("values") or []:
                if isinstance(v, dict):
                    curve_cat[f"{prefix0}-{v['value']}".lower()] = fam["category"]
        entry_oids = set()
        if fam.get("oid"):
            entry_oids.add(fam["oid"])
        for v in (fam.get("oidMap") or {}).values():
            entry_oids.update(v if isinstance(v, list) else [v])
        prefix = "-".join(fam.get("prefix") or [fam["id"]])
        for n in [fam["id"]] + ["-".join(a) for a in fam.get("aliases") or []]:
            curve_names.setdefault(n.lower(), set()).update(entry_oids)
        for p in fam.get("parameters") or []:
            for v in p.get("values") or []:
                if isinstance(v, dict):
                    curve_names.setdefault(f"{prefix}-{v['value']}".lower(), set()).update(_value_oids(v))

    failures, info = [], []
    typed, inline_names = 0, 0
    for fam in families:
        if str(fam.get("category", "")).startswith("curve"):
            continue
        oidmap_keys = {str(k).lower() for k in (fam.get("oidMap") or {})}
        for p in fam.get("parameters") or []:
            if p.get("name") != "ellipticCurve":
                continue
            values = [v for v in (p.get("values") or []) if isinstance(v, dict)]
            if p.get("type") == "curve":
                typed += 1
                cats = p.get("curveCategories") or []
                allowed = [str(c).lower() for c in (p.get("curves") or [])]
                if not cats:
                    failures.append(f"{fam['id']}: curve-typed ellipticCurve must declare curveCategories (algorithm/curve compatibility)")
                for c in cats:
                    if c not in CATEGORY_VOCABULARY or not str(c).startswith("curve/"):
                        failures.append(f"{fam['id']}: curveCategories value '{c}' is not a curve/* category")
                for a in allowed:
                    if a not in curve_names:
                        failures.append(f"{fam['id']}: curves allow-list entry '{a}' is not a registered curve")
                for v in values:
                    name = str(v["value"]); inline_names += 1
                    key = name.lower()
                    if _value_oids(v):
                        failures.append(f"{fam['id']} {name}: curve-typed value must not carry an OID ({', '.join(_value_oids(v))})")
                    if key not in curve_names and key not in oidmap_keys:
                        failures.append(f"{fam['id']} {name}: inline name is neither a registered curve nor an oidMap key of the entry")
                        continue
                    if key not in curve_names:
                        info.append(f"{fam['id']} {name}: algorithm-local extension name (OID on the entry's oidMap)")
                        continue
                    target = redirect.get(key, key)
                    cat = curve_cat.get(target)
                    if cats and cat not in cats:
                        failures.append(f"{fam['id']} {name}: override names a {cat} curve outside curveCategories {cats}")
                    if allowed and target not in allowed:
                        failures.append(f"{fam['id']} {name}: override names a curve outside the closed curves list")
            else:
                if fam["id"] not in enumerated_ok:
                    failures.append(f"{fam['id']}: ellipticCurve parameter is `type: {p.get('type')}` — must be `type: curve`")
                for v in values:
                    oids = _value_oids(v)
                    expected = curve_names.get(str(v["value"]).lower())
                    if oids and expected and not set(oids) <= expected:
                        failures.append(f"{fam['id']} {v['value']}: value {', '.join(oids)} vs curve entry {', '.join(sorted(expected))}")

    if failures:
        print(f"  FAIL  {len(failures)} ellipticCurve problem(s):")
        for f in failures:
            print(f"          {f}")
    else:
        print(f"  OK    {typed} curve-typed ellipticCurve parameter(s), {inline_names} inline name(s) all resolve; "
              f"no curve OID outside the curve registry")
    for m in info:
        print(f"  INFO  {m}")
    return not failures


# ---------------------------------------------------------------------------
# Documentation lint (checks 21-24)
# ---------------------------------------------------------------------------

# Records of findings and dated history quote stale terms and former ids on purpose.
DOC_LINT_EXCLUDED = ("sync-audit-", "content-update-plan.md", "registry-oid-coverage-audit.md",
                     "spdx-pqc-property-review.md")

# Terms that no longer exist in the data model or the code. Each maps to its replacement.
STALE_TERMS = [
    (re.compile(r"`segments\b|\bsegments:|\bSegments field"), "`parameters`"),
    (re.compile(r"\bAlgorithmRegistry(?!Test)\b"), "`CryptographicRegistry`"),
    (re.compile(r"\bietfIkev2\b"), "`ietf-ikev2`"),
    (re.compile(r"\bequivalentPattern\b"), "`preferredPattern`"),
]

CHECK_COUNT_CLAIM = re.compile(
    r"\b(\d+) (?:cross-file consistency|cross-file|consistency) checks\b|\bAll (\d+) Checks\b|\((\d+) checks\)")


def _documentation_files(base: Path) -> list[Path]:
    """Hand-maintained documentation: top-level, management, inventory and validator markdown."""
    module = base / "ae-pattern-validator"
    files = sorted(base.glob("*.md")) + sorted((base / "management").glob("*.md"))
    files += [base / "inventory" / "README.md", module / "README.md",
              module / "src" / "main" / "resources" / "registry" / "README.md"]
    return [f for f in files if f.exists() and not any(x in f.name for x in DOC_LINT_EXCLUDED)]


def check_stale_terms(base: Path, check_count: int) -> bool:
    """Check 21: documentation must not use retired terms, and every stated number of consistency
    checks must equal the number of checks this script runs."""
    problems = []
    files = _documentation_files(base) + [base / "scripts" / "check.sh"]
    for f in files:
        for no, line in enumerate(f.read_text().splitlines(), 1):
            for regex, replacement in STALE_TERMS:
                m = regex.search(line)
                if m:
                    problems.append(f"{f.relative_to(base)}:{no}  '{m.group(0)}' is retired — use {replacement}")
            for m in CHECK_COUNT_CLAIM.finditer(line):
                claimed = int(next(g for g in m.groups() if g))
                if claimed != check_count:
                    problems.append(f"{f.relative_to(base)}:{no}  claims {claimed} checks, "
                                    f"the validator runs {check_count}")
    if problems:
        for p in problems:
            print(f"  FAIL  {p}")
        return False
    print(f"  OK    no retired terms and no wrong check counts in {len(files)} files")
    return True


def check_documented_ids(families: list[dict], base: Path) -> bool:
    """Check 22: every `cdx:` / `spdx:` identifier named in the documentation is a registry entry."""
    # Former ids that the documentation mentions as history (the mapping was corrected or removed).
    ids = {f.get("id") for f in families} | {"spdx:gost"}
    regex = re.compile(r"`((?:cdx|spdx):[A-Za-z0-9_+./-]+)`")
    problems = []
    seen = set()
    files = _documentation_files(base)
    for f in files:
        for no, line in enumerate(f.read_text().splitlines(), 1):
            for m in regex.finditer(line):
                seen.add(m.group(1))
                if m.group(1) not in ids:
                    problems.append(f"{f.relative_to(base)}:{no}  `{m.group(1)}` is not a registry entry")
    if problems:
        for p in problems:
            print(f"  FAIL  {p}")
        return False
    print(f"  OK    {len(seen)} distinct cdx:/spdx: identifiers in {len(files)} files all resolve")
    return True


def check_heading_counts(base: Path) -> bool:
    """Check 23: a heading that states a count — "(93 patterns)" — must match the rows of the table
    in its section, and a parent heading ending in "(294)" must equal the sum of its subsections."""
    heading = re.compile(r"^(#{1,6})\s+(.*)$")
    counted = re.compile(r"\((\d+) patterns\)\s*$")
    total = re.compile(r"\((\d+)\)\s*$")
    problems = []
    checked = 0
    for f in _documentation_files(base):
        lines = f.read_text().splitlines()
        sections = []  # [level, line number, title, claimed, rows, is_total]
        in_code = False
        for no, line in enumerate(lines, 1):
            if line.startswith("```"):
                in_code = not in_code
            if in_code:
                continue
            m = heading.match(line)
            if m:
                title = m.group(2)
                c, t = counted.search(title), total.search(title)
                sections.append([len(m.group(1)), no, title, int((c or t).group(1)) if (c or t) else None,
                                 0, bool(t and not c)])
            elif sections and line.startswith("|") and not re.match(r"^\|[\s:|-]+\|\s*$", line):
                sections[-1][4] += 1
        for i, (level, no, title, claimed, rows, is_total) in enumerate(sections):
            if claimed is None:
                continue
            if is_total:
                children = []
                for child in sections[i + 1:]:
                    if child[0] <= level:
                        break
                    if child[0] == level + 1 and child[3] is not None:
                        children.append(child[3])
                if not children:
                    continue
                actual = sum(children)
            else:
                actual = rows - 1  # minus the table header row
            checked += 1
            if actual != claimed:
                problems.append(f"{f.relative_to(base)}:{no}  heading states {claimed}, "
                                f"{'subsections sum to' if is_total else 'table has'} {actual}")
    if problems:
        for p in problems:
            print(f"  FAIL  {p}")
        return False
    print(f"  OK    {checked} counted headings match their tables and subsections")
    return True


def check_readme_index(base: Path) -> bool:
    """Check 24: the top-level README links every document, script and inventory file. Documents listed by
    path in `.gitignore` are local working files and are not expected in the README."""
    readme = base / "README.md"
    text = readme.read_text()
    gitignore = base / ".gitignore"
    ignored = {line.strip().lstrip("/") for line in gitignore.read_text().splitlines()
               if line.strip().startswith("/")} if gitignore.exists() else set()
    module = base / "ae-pattern-validator"
    expected = [p for p in sorted(base.glob("*.md")) if p.name != "README.md"]
    expected += sorted((base / "management").glob("*.md"))
    expected += [p for p in sorted((base / "scripts").iterdir()) if p.suffix in (".py", ".sh")]
    expected += [p for p in sorted((base / "inventory").iterdir()) if p.suffix in (".md", ".xlsx")]
    expected += [module / "src" / "main" / "resources" / "registry" / "README.md"]
    expected = [p for p in expected if p.relative_to(base).as_posix() not in ignored]
    missing = [p.relative_to(base).as_posix() for p in expected
               if p.exists() and f"]({p.relative_to(base).as_posix()})" not in text]
    if missing:
        for p in missing:
            print(f"  FAIL  README.md does not link {p}")
        return False
    print(f"  OK    README.md links all {len(expected)} documents, scripts and inventory files")
    return True


def check_registry_readme_figures(families: list[dict], yaml_files: list[tuple[str, dict]], base: Path) -> bool:
    """Check 25: hand-written figures of the registry README — per-file entry counts, alias, parameter and
    implicit-parameter counts, per-protocol composite counts — and its subType tables against the YAML."""
    readme = base / "ae-pattern-validator" / "src" / "main" / "resources" / "registry" / "README.md"
    text = readme.read_text()
    problems = []

    def expect(label: str, claimed, actual) -> None:
        if claimed is None:
            problems.append(f"{label}: no figure found in the registry README")
        elif int(claimed) != actual:
            problems.append(f"{label}: README says {claimed}, YAML has {actual}")

    def find(pattern: str):
        m = re.search(pattern, text)
        return m.group(1) if m else None

    for name, data in yaml_files:
        expect(f"entries in {name}", find(r"\| `" + re.escape(name) + r"` \| (\d+) \|"),
               len(data.get("entries") or []))

    algorithms = [f for f in families if f.get("type", "algorithm") == "algorithm"]
    composites = [f for f in families if f.get("type") == "composite"]
    parameters = [p for f in algorithms for p in (f.get("parameters") or [])]
    constrained = [p for p in parameters if p.get("values") or p.get("rule") or "min" in p or "max" in p]
    expect("alias definitions", find(r"\*\*(\d+) alias definitions\*\*"),
           sum(len(f.get("aliases") or []) for f in algorithms))
    expect("parameter definitions", find(r"\*\*(\d+) parameter definitions\*\*"), len(parameters))
    expect("parameter definitions with values or rules",
           find(r"parameter definitions\*\*, (\d+) of them"), len(constrained))
    expect("implicit parameter definitions", find(r"\*\*(\d+) implicit parameter definitions\*\*"),
           sum(len(f.get("implicitParameters") or []) for f in algorithms))
    expect("composite entries", find(r"\*\*(\d+) composite entries\*\*"), len(composites))
    for protocol in sorted({f.get("protocol") for f in composites}):
        expect(f"{protocol} composite entries", find(r"\*\*(\d+) " + re.escape(protocol) + r"\*\* entries"),
               sum(1 for f in composites if f.get("protocol") == protocol))

    documented = set(re.findall(r"^\| `([A-Za-z0-9]+)` \|", text, re.M))
    for sub_type in sorted({f.get("subType") for f in families if f.get("subType")}):
        if sub_type not in documented:
            problems.append(f"subType `{sub_type}` is used in the YAML but not documented in the registry README")

    if problems:
        for problem in problems:
            print(f"  FAIL  {problem}")
        return False
    print(f"  OK    per-file, alias, parameter and per-protocol figures and all subTypes match the YAML")
    return True


# Registry files whose entries are covered by their own coverage classes (SpdxCoverageTest,
# CycloneDxRegistryCoverageTest, CycloneDxCurveCoverageTest) and resolve to entries of other files.
INSTANCE_COVERAGE_EXCLUDED_FILES = ("cr-cdx.yaml", "cr-spdx.yaml", "cr-ecc-curves.yaml")


def check_instance_test_coverage(yaml_files: list[tuple[str, dict]]) -> bool:
    """Check 26: every algorithm entry of the canonical registry files is asserted by an instance test, and
    no prefix or alias token contains a dash (patterns are split at dashes, so such an entry never matches)."""
    import autogen_derived

    problems = []
    for name, data in yaml_files:
        for entry in data.get("entries") or []:
            for tokens in [entry.get("prefix") or []] + list(entry.get("aliases") or []):
                if any("-" in str(token) for token in tokens):
                    problems.append(f"{name}: {entry.get('id')} has an unmatchable prefix/alias token in {tokens}")

    asserted = {family for mode, _, family in autogen_derived.tested_patterns() if mode == "INSTANCE"}
    expected = [(name, entry["id"]) for name, data in yaml_files if name not in INSTANCE_COVERAGE_EXCLUDED_FILES
                for entry in data.get("entries") or [] if entry.get("type", "algorithm") == "algorithm"]
    problems += [f"{name}: {entry_id} is not asserted by any instance test"
                 for name, entry_id in expected if entry_id not in asserted]

    if problems:
        for problem in problems:
            print(f"  FAIL  {problem}")
        return False
    print(f"  OK    all {len(expected)} algorithm entries of the canonical files are asserted by an instance test; "
          "no prefix or alias token contains a dash")
    return True


# ---------------------------------------------------------------------------
# Extended assessment and identity model (check 27)
# ---------------------------------------------------------------------------

# Keys of an authority block. `rules` is allowed on entry-level blocks only.
AUTHORITY_BLOCK_KEYS = {"term", "status", "source", "basis", "condition", "requires", "until", "useUpTo",
                        "note", "phases", "processing", "implementation", "conditions", "citations", "rules", "previous"}
# `previous` keeps the block a revision superseded, verbatim, plus the day until which it was recorded.
PREVIOUS_KEYS = (AUTHORITY_BLOCK_KEYS - {"previous"}) | {"recordedUntil"}
# `processing` records the status for processing already-protected information where it cannot be derived
# from the block's status.
PROCESSING_KEYS = {"term", "status", "until", "phases", "note", "conditions", "citations"}
# `implementation` records the requirement to implement, where the source states it apart from the
# requirement to use (RFC 8945 Table 3, IANA DNS Security Algorithm Numbers); its `processing` is the
# requirement to implement validation.
IMPLEMENTATION_KEYS = {"term", "status", "note", "processing"}
# `term` is the authority's own word; the normalized `status` is derived from it through the authority
# register (authorities.yaml): `status` for applying new protection, `processingStatus` for processing.
TERM_KEYS = {"term", "label", "definition", "kindOf", "note", "status", "processingStatus", "citations", "verdict"}
CONDITION_TYPES = {"usage-limit", "conformance", "recommendation", "legacy-provenance", "note"}
CITATION_KEYS = {"source", "section", "table", "page", "anchor", "quote"}
RANGE_KEYS = {"gte", "gt", "lte", "lt"}
PROPERTY_KINDS = {"named", "measured"}
SOURCE_MATURITIES = {"final", "draft", "withdrawn", "living"}
IANA_CODE_POINT_REGISTRIES = {"cose-alg", "jose-alg", "ikev2-encr", "ikev2-prf", "ikev2-integ", "ikev2-ke",
                              "tls-supported-group", "tls-signature-scheme", "tls-cipher-suite"}
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


def _iso(value) -> "date | None":
    from datetime import date
    if not isinstance(value, str) or not ISO_DATE_RE.match(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _check_term(label: str, obj: dict, vocabulary: "dict | None", processing: bool) -> list[str]:
    """`term` must belong to the authority's vocabulary and `status` must be the status the term maps to."""
    if "term" not in obj:
        return []
    if not vocabulary:
        return [f"{label}: `term` given, but the authority has no vocabulary in authorities.yaml"]
    entry = vocabulary.get(obj["term"])
    if entry is None:
        return [f"{label}: term '{obj['term']}' is not in the authority's vocabulary {sorted(vocabulary)}"]
    expected = entry.get("processingStatus", entry.get("status")) if processing else entry.get("status")
    if obj.get("status") != expected:
        return [f"{label}: status '{obj.get('status')}' is not the meaning of term '{obj['term']}' "
                f"({'processing: ' if processing else ''}'{expected}')"]
    return []


def _check_phases(label: str, block: dict, vocabulary: "dict | None", processing: bool, today) -> list[str]:
    """`phases`: ordered, contiguous list of { term, status, from, until }; only the first phase may omit `from`,
    only the last may omit `until`. The block's `term` / `status` / `until` must repeat the phase in force
    today."""
    statuses = VALID_STATUSES
    from datetime import timedelta
    phases = block.get("phases")
    if phases is None:
        return []
    if not isinstance(phases, list) or not phases:
        return [f"{label}: `phases` must be a non-empty list"]
    problems = []
    previous_until = None
    in_force = None
    for i, phase in enumerate(phases):
        where = f"{label} phases[{i}]"
        if not isinstance(phase, dict) or set(phase) - {"term", "status", "from", "until"}:
            problems.append(f"{where}: expected {{ term, status, from, until }}")
            continue
        if phase.get("status") not in statuses:
            problems.append(f"{where}: invalid status '{phase.get('status')}'")
        problems += _check_term(where, phase, vocabulary, processing)
        start, end = _iso(phase.get("from")), _iso(phase.get("until"))
        if "from" in phase and start is None or "until" in phase and end is None:
            problems.append(f"{where}: `from` / `until` must be ISO dates (YYYY-MM-DD)")
            continue
        if start is None and i > 0:
            problems.append(f"{where}: only the first phase may omit `from`")
        if end is None and i < len(phases) - 1:
            problems.append(f"{where}: only the last phase may omit `until`")
        if start and end and end < start:
            problems.append(f"{where}: `until` lies before `from`")
        if i > 0 and start and previous_until and start != previous_until + timedelta(days=1):
            problems.append(f"{where}: does not follow the previous phase without a gap or overlap")
        previous_until = end
        if (start is None or start <= today) and (end is None or today <= end):
            in_force = phase
    if problems:
        return problems
    if in_force is None:
        return [f"{label}: no phase is in force on {today}"]
    if block.get("term") != in_force.get("term"):
        problems.append(f"{label}: term '{block.get('term')}' differs from the phase in force on {today} "
                        f"('{in_force.get('term')}')")
    if block.get("status") != in_force["status"]:
        problems.append(f"{label}: status '{block.get('status')}' differs from the phase in force on {today} "
                        f"('{in_force['status']}')")
    expected_until = in_force["until"][:4] if "until" in in_force else None
    if (str(block["until"]) if block.get("until") is not None else None) != expected_until:
        problems.append(f"{label}: until '{block.get('until')}' differs from the phase in force on {today} "
                        f"(expected {expected_until})")
    return problems


def _check_citations(label: str, block: dict, source_ids: set) -> list[str]:
    problems = []
    citations = block.get("citations")
    if citations is None:
        return problems
    if not isinstance(citations, list) or not citations:
        return [f"{label}: `citations` must be a non-empty list"]
    for i, citation in enumerate(citations):
        where = f"{label} citations[{i}]"
        if not isinstance(citation, dict) or set(citation) - CITATION_KEYS or "source" not in citation:
            problems.append(f"{where}: expected {{ source, section, table, page, anchor, quote }} with a `source`")
        elif citation["source"] not in source_ids:
            problems.append(f"{where}: source '{citation['source']}' is not in sources.yaml")
        elif any(not isinstance(v, str) for v in citation.values()):
            problems.append(f"{where}: all fields must be strings")
    return problems


def _check_conditions(label: str, block: dict, source_ids: set) -> list[str]:
    problems = []
    conditions = block.get("conditions")
    if conditions is None:
        return problems
    if not isinstance(conditions, list) or not conditions:
        return [f"{label}: `conditions` must be a non-empty list"]
    for i, condition in enumerate(conditions):
        where = f"{label} conditions[{i}]"
        if not isinstance(condition, dict) or set(condition) - {"type", "text", "citations"}:
            problems.append(f"{where}: expected {{ type, text, citations }}")
            continue
        if condition.get("type") not in CONDITION_TYPES:
            problems.append(f"{where}: invalid type '{condition.get('type')}' (expected {sorted(CONDITION_TYPES)})")
        if not isinstance(condition.get("text"), str) or not condition["text"].strip():
            problems.append(f"{where}: `text` is required")
        problems += _check_citations(where, condition, source_ids)
    return problems


def _check_assessment(label: str, block: dict, source_ids: set, today, scope_names: "set | None",
                      vocabulary: "dict | None" = None) -> list[str]:
    """Validate the extended fields of one authority block. `scope_names` is the set of parameter and property
    names a rule may refer to; None where `rules` is not allowed (parameter values, implicit parameters)."""
    problems = []
    unknown = set(block) - AUTHORITY_BLOCK_KEYS
    if unknown:
        problems.append(f"{label}: unknown field(s) {sorted(unknown)}")
    if "previous" in block:
        previous = block["previous"]
        if not isinstance(previous, dict) or not previous or set(previous) - PREVIOUS_KEYS:
            problems.append(f"{label} previous: expected the superseded block plus `recordedUntil`")
        elif _iso(previous.get("recordedUntil")) is None:
            problems.append(f"{label} previous: `recordedUntil` must be an ISO date")
        elif "status" in previous and previous["status"] not in VALID_STATUSES:
            problems.append(f"{label} previous: invalid status '{previous['status']}'")
    problems += _check_term(label, block, vocabulary, False)
    problems += _check_phases(label, block, vocabulary, False, today)
    problems += _check_citations(label, block, source_ids)
    problems += _check_conditions(label, block, source_ids)

    processing = block.get("processing")
    if processing is not None:
        where = f"{label} processing"
        if not isinstance(processing, dict) or set(processing) - PROCESSING_KEYS or "status" not in processing:
            problems.append(f"{where}: expected {{ {', '.join(sorted(PROCESSING_KEYS))} }} with a `status`")
        else:
            if processing["status"] not in VALID_STATUSES:
                problems.append(f"{where}: invalid status '{processing['status']}'")
            problems += _check_term(where, processing, vocabulary, True)
            problems += _check_phases(where, processing, vocabulary, True, today)
            problems += _check_citations(where, processing, source_ids)
            problems += _check_conditions(where, processing, source_ids)

    implementation = block.get("implementation")
    if implementation is not None:
        where = f"{label} implementation"
        if not isinstance(implementation, dict) or set(implementation) - IMPLEMENTATION_KEYS \
                or implementation.get("status") not in VALID_STATUSES:
            problems.append(f"{where}: expected {{ {', '.join(sorted(IMPLEMENTATION_KEYS))} }} with a valid `status`")
        else:
            problems += _check_term(where, implementation, vocabulary, False)
            nested = implementation.get("processing")
            if nested is not None:
                if not isinstance(nested, dict) or set(nested) - {"term", "status"} \
                        or nested.get("status") not in VALID_STATUSES:
                    problems.append(f"{where} processing: expected {{ term, status }} with a valid `status`")
                else:
                    problems += _check_term(f"{where} processing", nested, vocabulary, False)

    rules = block.get("rules")
    if rules is not None:
        if scope_names is None:
            problems.append(f"{label}: `rules` is allowed on entry-level authority blocks only")
        elif not isinstance(rules, list) or not rules:
            problems.append(f"{label}: `rules` must be a non-empty list")
        else:
            for i, rule in enumerate(rules):
                where = f"{label} rules[{i}]"
                when = rule.get("when") if isinstance(rule, dict) else None
                if not isinstance(when, dict) or not when:
                    problems.append(f"{where}: a non-empty `when` map is required")
                    continue
                for name, scope in when.items():
                    if name not in scope_names:
                        problems.append(f"{where}: `when` names '{name}', which is neither a parameter nor a "
                                        f"property of the entry")
                    if isinstance(scope, dict):
                        if not scope or set(scope) - RANGE_KEYS or any(
                                isinstance(v, bool) or not isinstance(v, (int, float)) for v in scope.values()):
                            problems.append(f"{where}: range of '{name}' must use numeric {sorted(RANGE_KEYS)}")
                    elif isinstance(scope, list) and not scope:
                        problems.append(f"{where}: value list of '{name}' is empty")
                body = {k: v for k, v in rule.items() if k != "when"}
                if body.get("status") not in VALID_STATUSES:
                    problems.append(f"{where}: invalid or missing status '{body.get('status')}'")
                if "rules" in body:
                    problems.append(f"{where}: rules cannot be nested")
                problems += _check_assessment(where, body, source_ids, today, None, vocabulary)
    return problems


def _check_identity_extensions(label: str, obj: dict, catalogue: "dict | None", entry_level: bool) -> list[str]:
    """Validate securityStrength / securityCategory / quantumVulnerable and the `registries.nist` and
    `registries.iana.codePoints` overlays of an entry or parameter value."""
    problems = []
    strength = obj.get("securityStrength")
    if strength is not None:
        bounds = list(strength.values()) if isinstance(strength, dict) and strength and not set(strength) - {"min", "max"} \
            else [strength]
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in bounds):
            problems.append(f"{label}: securityStrength must be bits as an integer or {{ min, max }}")
    category = obj.get("securityCategory")
    if category is not None and (isinstance(category, bool) or category not in (1, 2, 3, 4, 5)):
        problems.append(f"{label}: securityCategory must be 1 to 5")
    if "quantumVulnerable" in obj:
        if not entry_level:
            problems.append(f"{label}: quantumVulnerable is an entry-level field")
        elif not isinstance(obj["quantumVulnerable"], bool):
            problems.append(f"{label}: quantumVulnerable must be true or false")

    registries = obj.get("registries") or {}
    nist = registries.get("nist")
    if nist is not None:
        records = nist.get("record") if isinstance(nist, dict) else None
        records = [records] if isinstance(records, str) else records
        if not isinstance(nist, dict) or set(nist) - {"record", "dataset"} or not records \
                or not isinstance(nist.get("dataset"), str):
            problems.append(f"{label}: registries.nist must be {{ record: id or list of ids, dataset: version }}")
        elif catalogue is not None:
            known = {r["id"] for r in catalogue["records"]}
            for record in records:
                if record not in known:
                    problems.append(f"{label}: registries.nist.record '{record}' is not in the catalogue snapshot")
            if nist["dataset"] != catalogue["dataset"]["version"]:
                problems.append(f"{label}: registries.nist.dataset '{nist['dataset']}' differs from the snapshot "
                                f"({catalogue['dataset']['version']})")
    code_points = (registries.get("iana") or {}).get("codePoints") if isinstance(registries.get("iana"), dict) else None
    if code_points is not None:
        if not isinstance(code_points, list) or not code_points:
            problems.append(f"{label}: registries.iana.codePoints must be a non-empty list")
        else:
            for i, cp in enumerate(code_points):
                where = f"{label} registries.iana.codePoints[{i}]"
                if not isinstance(cp, dict) or set(cp) - {"registry", "value", "name", "pattern"} \
                        or "registry" not in cp or "value" not in cp:
                    problems.append(f"{where}: expected {{ registry, value, name, pattern }} with registry and value")
                elif cp["registry"] not in IANA_CODE_POINT_REGISTRIES:
                    problems.append(f"{where}: unknown IANA registry '{cp['registry']}'")
    return problems


def load_sources(registry_dir: Path) -> tuple[list[dict], list[str]]:
    """Load and validate the source register (sources.yaml). Returns (sources, problems)."""
    path = registry_dir / "sources.yaml"
    if not path.is_file():
        return [], []
    with open(path) as f:
        sources = (yaml.safe_load(f) or {}).get("sources") or []
    problems = []
    ids = [s.get("id") for s in sources]
    for source_id, count in Counter(ids).items():
        if count > 1:
            problems.append(f"sources.yaml: duplicate id '{source_id}'")
    for s in sources:
        where = f"sources.yaml {s.get('id')}"
        if not isinstance(s.get("id"), str) or not SOURCE_ID_RE.match(s["id"]):
            problems.append(f"{where}: invalid id")
        for required in ("designation", "title"):
            if not s.get(required):
                problems.append(f"{where}: `{required}` is required")
        if s.get("maturity") is not None and s["maturity"] not in SOURCE_MATURITIES:
            problems.append(f"{where}: invalid maturity '{s['maturity']}'")
        if s.get("published") is not None and _iso(s["published"]) is None:
            problems.append(f"{where}: `published` must be an ISO date")
        if s.get("supersedes") is not None and s["supersedes"] not in ids:
            problems.append(f"{where}: supersedes unknown source '{s['supersedes']}'")
    return sources, problems


def load_authorities(registry_dir: Path, source_ids: set) -> tuple[dict, list[str]]:
    """Load and validate the authority register (authorities.yaml). Returns ({authority id: {term: entry}},
    problems); an authority without terms maps to an empty vocabulary."""
    path = registry_dir / "authorities.yaml"
    if not path.is_file():
        return {}, []
    with open(path) as f:
        authorities = (yaml.safe_load(f) or {}).get("authorities") or []
    vocabularies, problems = {}, []
    for authority in authorities:
        where = f"authorities.yaml {authority.get('id')}"
        if not authority.get("id") or not authority.get("name"):
            problems.append(f"{where}: `id` and `name` are required")
            continue
        if authority["id"] in vocabularies:
            problems.append(f"{where}: duplicate id")
        problems += _check_citations(f"{where} termsDefinedIn", authority.get("termsDefinedIn") or {}, source_ids)
        vocabulary = {}
        for entry in authority.get("terms") or []:
            term_where = f"{where} term '{entry.get('term')}'"
            if not isinstance(entry.get("term"), str) or set(entry) - TERM_KEYS or not entry.get("definition"):
                problems.append(f"{term_where}: expected {{ {', '.join(sorted(TERM_KEYS))} }} with term and definition")
                continue
            if entry["term"] in vocabulary:
                problems.append(f"{term_where}: duplicate term")
            for key in ("status", "processingStatus"):
                # a term without `status` is a classification without a posture (TCG: Assigned)
                if key in entry and entry.get(key) not in VALID_STATUSES:
                    problems.append(f"{term_where}: `{key}` must be a registry status, found '{entry.get(key)}'")
            # `verdict: none`: the term states no verdict although it maps to a status (IANA: Recommended N)
            if "verdict" in entry and entry["verdict"] != "none":
                problems.append(f"{term_where}: `verdict` must be 'none' or absent, found '{entry['verdict']}'")
            problems += _check_citations(term_where, entry, source_ids)
            vocabulary[entry["term"]] = entry
        for entry in vocabulary.values():
            if entry.get("kindOf") is not None and entry["kindOf"] not in vocabulary:
                problems.append(f"{where} term '{entry['term']}': kindOf names unknown term '{entry['kindOf']}'")
        vocabularies[authority["id"]] = vocabulary
    return vocabularies, problems


def check_extended_model(families: list[dict], registry_dir: Path, base: Path) -> bool:
    """Check 27: the extended assessment and identity fields are well-formed: `term` against the authority
    register (and `status` is the meaning of the term), `phases` (and the block's status is the phase in force
    today), `processing`, `rules`, `conditions`, `citations` against the source register,
    `properties`, security strength fields, and the `registries.nist` / `registries.iana.codePoints` overlays."""
    import json
    from datetime import date
    today = date.today()
    sources, problems = load_sources(registry_dir)
    source_ids = {s.get("id") for s in sources}
    vocabularies, authority_problems = load_authorities(registry_dir, source_ids)
    problems += authority_problems
    snapshot = base / "sources" / "nist" / "crypto-status.json"
    catalogue = json.loads(snapshot.read_text(encoding="utf-8")) if snapshot.is_file() else None
    used = Counter()

    def assess(label: str, obj: dict, scope_names: "set | None"):
        found = []
        for auth_id, block in (obj.get("authorities") or {}).items():
            if not isinstance(block, dict):
                continue
            if vocabularies and auth_id not in vocabularies:
                found.append(f"{label}: authority '{auth_id}' is not declared in authorities.yaml")
            found += _check_assessment(f"{label} {auth_id}", block, source_ids, today, scope_names,
                                       vocabularies.get(auth_id))
            for key in ("term", "phases", "processing", "rules", "conditions", "citations"):
                if key in block:
                    used[key] += 1
        return found

    for fam in families:
        name = fam.get("id", fam.get("family", "<unknown>"))
        properties = fam.get("properties")
        property_names = set()
        if properties is not None:
            used["properties"] += 1
            if not isinstance(properties, list) or not properties:
                problems.append(f"{name}: `properties` must be a non-empty list")
            else:
                for prop in properties:
                    if not isinstance(prop, dict) or not prop.get("name") or prop.get("kind") not in PROPERTY_KINDS \
                            or set(prop) - {"name", "kind", "description", "unit", "values"}:
                        problems.append(f"{name}: property must be {{ name, kind: named | measured, description, "
                                        f"unit, values }}: {prop}")
                    else:
                        property_names.add(prop["name"])
        parameter_names = {p.get("name") for p in fam.get("parameters") or []}
        clash = property_names & parameter_names
        if clash:
            problems.append(f"{name}: {sorted(clash)} declared both as parameter and as property")
        problems += assess(name, fam, parameter_names | property_names)
        problems += _check_identity_extensions(name, fam, catalogue, True)
        for key in ("securityStrength", "securityCategory", "quantumVulnerable"):
            used[key] += key in fam
        for overlay in ("nist",):
            used["registries.nist"] += overlay in (fam.get("registries") or {})
        for ip in fam.get("implicitParameters") or []:
            problems += assess(f"{name} implicitParam {ip.get('name')}", ip, None)
        for param in fam.get("parameters") or []:
            for val in param.get("values") or []:
                if isinstance(val, dict):
                    label = f"{name}.{param.get('name')}.{val.get('value')}"
                    problems += assess(label, val, None)
                    problems += _check_identity_extensions(label, val, catalogue, False)
                    used["registries.nist"] += "nist" in (val.get("registries") or {})

    if problems:
        for problem in problems:
            print(f"  FAIL  {problem}")
        return False
    if catalogue is None:
        print("  WARN  sources/nist/crypto-status.json not found; registries.nist references not verified")
    usage = ", ".join(f"{key} {count}" for key, count in sorted(used.items()) if count) or "none in use yet"
    with_terms = sum(1 for v in vocabularies.values() if v)
    print(f"  OK    {len(sources)} sources and {len(vocabularies)} authorities ({with_terms} with a term vocabulary) "
          f"in the registers; extended fields well-formed ({usage}); "
          f"phase in force evaluated for {today}")
    return True


# ---------------------------------------------------------------------------
# NIST postures against the status catalogue (checks 28 and 29)
# ---------------------------------------------------------------------------

# Uses of the catalogue that stand for new protection; the other uses are processing of protected data.
NIST_NEW_PROTECTION_USES = {"sign", "encrypt", "apply", "mac-generate", "derive", "ke-initiate", "wrap", "generate",
                            "key-establish", "use"}


def _nist_objects(families: list[dict]):
    """(label, object, entry) for every entry, implicit parameter and parameter value."""
    for fam in families:
        name = fam.get("id", fam.get("family", "<unknown>"))
        yield name, fam, fam
        for ip in fam.get("implicitParameters") or []:
            yield f"{name} implicitParam {ip.get('name')}", ip, fam
        for param in fam.get("parameters") or []:
            for val in param.get("values") or []:
                if isinstance(val, dict):
                    yield f"{name}.{param.get('name')}.{val.get('value')}", val, fam


def _nist_records_of(obj: dict) -> list[str]:
    record = ((obj.get("registries") or {}).get("nist") or {}).get("record")
    return [record] if isinstance(record, str) else list(record or [])


def _block_timeline(block: dict) -> tuple:
    """The phases of a block as (term, from, until) tuples; a block without `phases` has one open phase."""
    if block.get("phases"):
        return tuple((p.get("term"), p.get("from"), p.get("until")) for p in block["phases"])
    return ((block.get("term"), None, None),)


def check_nist_catalogue(families: list[dict], base: Path) -> bool:
    """Check 28: round trip against the NIST status catalogue snapshot (sources/nist/crypto-status.json).
    Every `nist:` block that carries a term (and is not derived: basis `rule` or `scope`) has the timeline of a
    status row of the catalogue: of the record the object links to, else of the record of its entry, else of
    the rows whose source quote it cites, else of any record; the block itself and its rules for a new-protection use, `processing` for any use. Every record is linked by
    `registries.nist`, and every OID and IANA code point of the catalogue is recorded."""
    import json
    snapshot = base / "sources" / "nist" / "crypto-status.json"
    if not snapshot.is_file():
        print("  WARN  sources/nist/crypto-status.json not found; NIST postures not verified against the catalogue")
        return True
    catalogue = json.loads(snapshot.read_text(encoding="utf-8"))
    new_protection, any_use = {}, {}
    cited_new, cited_any = {}, {}          # (source id, quote) -> timelines of the rows with that quote
    for record in catalogue["records"]:
        for row in record.get("status") or []:
            timeline = tuple((p.get("status"), p.get("from"), p.get("until")) for p in row["timeline"])
            any_use.setdefault(record["id"], set()).add(timeline)
            quotes = [(s.get("source"), s.get("quote")) for s in row.get("sources") or [] if s.get("quote")]
            for quote in quotes:
                cited_any.setdefault(quote, set()).add(timeline)
                if NIST_NEW_PROTECTION_USES & set(row.get("uses") or []):
                    cited_new.setdefault(quote, set()).add(timeline)
            if NIST_NEW_PROTECTION_USES & set(row.get("uses") or []):
                new_protection.setdefault(record["id"], set()).add(timeline)
    record_ids = [r["id"] for r in catalogue["records"]]

    problems, linked, points = [], set(), set()
    checked = Counter()

    def timelines(records, table):
        return set().union(*(table.get(r, set()) for r in records))

    def compare(label, block, records, scope):
        found = []
        parts = [("", block, new_protection)] + [(f" rules[{i}]", rule, new_protection)
                                                 for i, rule in enumerate(block.get("rules") or [])
                                                 if isinstance(rule, dict) and rule.get("term")]
        for suffix, part, table in parts:
            if _block_timeline(part) not in timelines(records, table):
                found.append(f"{label}{suffix}: timeline {_block_timeline(part)} is not a new-protection timeline "
                             f"of {scope}")
            processing = part.get("processing")
            if isinstance(processing, dict) and processing.get("term") \
                    and _block_timeline(processing) not in timelines(records, any_use):
                found.append(f"{label}{suffix} processing: timeline {_block_timeline(processing)} is not a "
                             f"timeline of {scope}")
        return found

    def quotes_of(part):
        return [(c.get("source"), c.get("quote")) for c in part.get("citations") or []
                if isinstance(c, dict) and c.get("quote")]

    def compare_cited(label, block):
        """Problems of a block against the rows it cites; None when it cites no catalogue quote."""
        own_quotes = [q for q in quotes_of(block) if q in cited_any]
        if not own_quotes:
            return None
        found = []
        if _block_timeline(block) not in timelines(own_quotes, cited_new):
            found.append(f"{label}: timeline {_block_timeline(block)} is not a new-protection timeline of the "
                         f"catalogue rows it cites")
        processing = block.get("processing")
        if isinstance(processing, dict) and processing.get("term"):
            quotes = [q for q in quotes_of(processing) if q in cited_any] or own_quotes
            if _block_timeline(processing) not in timelines(quotes, cited_any):
                found.append(f"{label} processing: timeline {_block_timeline(processing)} is not a timeline "
                             f"of the catalogue rows it cites")
        return found

    for label, obj, entry in _nist_objects(families):
        own = _nist_records_of(obj)
        linked.update(own)
        iana = (obj.get("registries") or {}).get("iana")
        for cp in (iana.get("codePoints") or []) if isinstance(iana, dict) else []:
            if isinstance(cp, dict):
                points.add((cp.get("registry"), str(cp.get("value"))))
        block = (obj.get("authorities") or {}).get("nist")
        if not isinstance(block, dict) or not block.get("term") or block.get("basis") in ("rule", "scope"):
            continue
        if own:
            checked["against the linked record"] += 1
            problems += compare(label, block, own, f"catalogue record {', '.join(own)}")
        elif _nist_records_of(entry) and not compare(label, block, _nist_records_of(entry), ""):
            checked["against the record of the entry"] += 1
        elif not block.get("rules") and compare_cited(label, block) is not None:
            # e.g. a hash function or curve value: its status comes from another record, which it cites
            checked["against the cited rows"] += 1
            problems += compare_cited(label, block)
        else:
            checked["against any record"] += 1
            problems += compare(label, block, record_ids, "any catalogue record")

    for record_id in record_ids:
        if record_id not in linked:
            problems.append(f"catalogue record '{record_id}' is not linked by any registries.nist")
    registry_oids = collect_oids(families)
    catalogue_oids = {o["value"] for r in catalogue["records"] for o in (r.get("identifiers") or {}).get("oid") or []}
    catalogue_oids |= {v["oid"] for p in catalogue.get("parameters") or [] for v in p.get("values") or [] if "oid" in v}
    for oid in sorted(catalogue_oids - registry_oids):
        problems.append(f"catalogue OID {oid} is not in the registry")
    catalogue_points = {(i["registry"], str(i["value"])) for r in catalogue["records"]
                        for i in (r.get("identifiers") or {}).get("iana") or []}
    for registry, value in sorted(catalogue_points - points):
        problems.append(f"catalogue IANA code point {registry} {value} is not recorded in registries.iana.codePoints")

    if problems:
        for problem in problems:
            print(f"  FAIL  {problem}")
        return False
    counts = ", ".join(f"{count} {key}" for key, count in sorted(checked.items()))
    print(f"  OK    dataset {catalogue['dataset']['version']}: NIST blocks with a term carry catalogue timelines "
          f"({counts}); all {len(record_ids)} records linked, {len(catalogue_oids)} OIDs and "
          f"{len(catalogue_points)} IANA code points recorded")
    return True


# The transition schedule of 2026-12-30 superseded the IR 8547 initial public draft and its 2035 horizon.
SUPERSEDED_NIST_DRAFT = re.compile(r"8547[^.|\n]{0,25}\b(IPD|initial public draft)\b", re.I)
NIST_2035 = re.compile(r"\b2035\b")
# In a document: 2035 in the same table cell or sentence part as a NIST reference
NIST_2035_HORIZON = re.compile(r"(NIST|IR 8547|SP 800-131A)[^|]{0,80}\b2035\b|\b2035\b[^|]{0,80}(NIST|IR 8547)")
# Lines that report the supersession itself, or the NSM-10 target year, are the historical record
NIST_HISTORICAL = re.compile(r"supersed|NSM-10", re.I)


def check_superseded_nist_horizon(families: list[dict], base: Path) -> bool:
    """Check 29: no `nist:` block outside its `previous` record cites the IR 8547 initial public draft or a 2035
    horizon, and no document does, except in a line that reports the supersession or the NSM-10 target year.
    The management folder holds the historical record and is exempt."""
    problems = []
    for label, obj, _entry in _nist_objects(families):
        block = (obj.get("authorities") or {}).get("nist")
        if not isinstance(block, dict):
            continue
        current = {k: v for k, v in block.items() if k != "previous"}
        text = yaml.safe_dump(current, allow_unicode=True, width=10000)
        if str(current.get("until")) == "2035" or NIST_2035.search(text):
            problems.append(f"{label}: nist block names the superseded 2035 horizon")
        if SUPERSEDED_NIST_DRAFT.search(text):
            problems.append(f"{label}: nist block cites the IR 8547 initial public draft")
    if problems:
        for problem in problems:
            print(f"  FAIL  {problem}")
        return False

    files = [f for f in _documentation_files(base) if f.parent.name != "management"]
    for f in files:
        for no, line in enumerate(f.read_text().splitlines(), 1):
            if NIST_HISTORICAL.search(line):
                continue
            if SUPERSEDED_NIST_DRAFT.search(line) or NIST_2035_HORIZON.search(line):
                problems.append(f"{f.relative_to(base)}:{no}  names the IR 8547 draft or a NIST 2035 horizon; the "
                                "transition schedule of 2026-12-30 superseded both")
    if problems:
        for problem in problems:
            print(f"  FAIL  {problem}")
        return False
    print(f"  OK    no nist block (outside `previous`) and none of {len(files)} documents names the IR 8547 initial "
          "public draft or a NIST 2035 horizon")
    return True


def main():
    if len(sys.argv) > 1:
        base = Path(sys.argv[1]).resolve()
    else:
        # Default: one level up from scripts/ -> repo root
        base = Path(__file__).resolve().parent.parent

    registry_dir = base / "ae-pattern-validator" / "src" / "main" / "resources" / "registry"
    if not registry_dir.is_dir():
        sys.exit(f"ERROR: registry directory not found: {registry_dir}")

    print(f"Base directory: {base}")
    print(f"Registry:       {registry_dir}")
    print()

    yaml_files = load_yaml_files(registry_dir)
    print(f"Loaded {len(yaml_files)} YAML files: {', '.join(n for n, _ in yaml_files)}")
    families = extract_families(yaml_files)
    print(f"Total families: {len(families)}")
    oids = collect_oids(families)
    print(f"Unique OIDs:    {len(oids)}")
    print()

    all_ok = True

    checks = [
        ("1. Family count vs READMEs",               lambda: check_family_count(families, base)),
        ("2. OID count vs README",                    lambda: check_oid_count(families, base)),
        ("3. Parameter name coverage (informational)",lambda: check_parameter_name_coverage(families, base)),
        ("4. patternStatus/preferredPattern invariant",lambda: check_deprecated_preferred_invariant(families)),
        ("5. Status values",                          lambda: check_status_values(families)),
        ("6. Duplicate family names",                 lambda: check_duplicate_families(families)),
        ("7. OID format",                             lambda: check_oid_format(families)),
        ("8. Test count vs report",                   lambda: check_test_count(base)),
        ("9. NIST/BSI authority divergence",          lambda: check_authority_divergence(base)),
        ("10. Heading style (noun-only rule)",        lambda: check_heading_style(base)),
        ("11. Composite schema (description / remarks / references / ietf-ikev2 / bsi.requires)",
                                                       lambda: check_composite_schema(families)),
        ("12. Summary Counts total (cryptographic-algorithms.md)",
                                                       lambda: check_summary_counts(base)),
        ("13. Category vocabulary (registry-category-taxonomy.md)",
                                                       lambda: check_category_vocabulary(families)),
        ("14. Lifecycle vocabulary (registry-lifecycle-taxonomy.md)",
                                                       lambda: check_lifecycle_vocabulary(families)),
        ("15. Catalogue OIDs YAML-backed or allowlisted",
                                                       lambda: check_markdown_only_oids(families, base)),
        ("16. SPDX id/OID reconciliation (alias -> family OID)",
                                                       lambda: check_spdx_oid_consistency(families)),
        ("17. TCG registry overlay + authority integrity",
                                                       lambda: check_tcg_integrity(families)),
        ("18. Category vocabulary: validator vs taxonomy doc",
                                                       lambda: check_category_vocab_matches_doc(families, base)),
        ("19. Category top-levels represented in the ## Taxonomy tree",
                                                       lambda: check_ascii_taxonomy_coverage(families, base)),
        ("20. ellipticCurve parameters vs curve registry",
                                                       lambda: check_curve_oid_duplication(families)),
        ("21. Retired terms and check counts in the documentation",
                                                       lambda: check_stale_terms(base, len(checks))),
        ("22. Documented cdx:/spdx: identifiers exist",
                                                       lambda: check_documented_ids(families, base)),
        ("23. Counted headings vs tables and subsections",
                                                       lambda: check_heading_counts(base)),
        ("24. README index completeness",              lambda: check_readme_index(base)),
        ("25. Registry README figures",                lambda: check_registry_readme_figures(families, yaml_files, base)),
        ("26. Instance test coverage of the registry", lambda: check_instance_test_coverage(yaml_files)),
        ("27. Extended assessment and identity model", lambda: check_extended_model(families, registry_dir, base)),
        ("28. NIST postures vs status catalogue",      lambda: check_nist_catalogue(families, base)),
        ("29. Superseded NIST horizon",                lambda: check_superseded_nist_horizon(families, base)),
    ]

    for title, fn in checks:
        print(f"--- {title} ---")
        if not fn():
            all_ok = False
        print()

    if all_ok:
        print("ALL CHECKS PASSED")
        sys.exit(0)
    else:
        print("SOME CHECKS FAILED")
        sys.exit(1)


if __name__ == "__main__":
    main()
