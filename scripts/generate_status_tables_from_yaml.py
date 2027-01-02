#!/usr/bin/env python3
"""
Generate status-comparison tables in the status markdown files from the
authoritative cr-*.yaml registry data.

Reads:
  - ae-pattern-validator/src/main/resources/registry/cr-*.yaml (composite and algorithm files)
  - the validator test sources (tested patterns), through autogen_derived.py
  - the catalogue rows of cryptographic-algorithms.md and the two status documents

Writes back into:
  - cryptographic-protocol-status.md             (SSH, IPsec, Kerberos, DNSSEC comparison tables)
  - cryptographic-tls-cipher-suites.md           (decomposition §1–§11, BSI §12, NIST §13)
  - registry README.md                           (category and lifecycle distributions)
  - cryptographic-algorithms.md                  (Summary Counts, PQC lifecycle counts)
  - management/validator-test-report.md          (Registry Statistics, Appendix A and B)
  - cryptographic-authority-inconsistencies.md   (divergence statistics)

Replaces content between AUTOGEN markers, e.g.

    <!-- AUTOGEN:BEGIN ssh-kex -->
    ... auto-generated table ...
    <!-- AUTOGEN:END ssh-kex -->

Hand-written content outside marker pairs is preserved verbatim.

Usage:
    python3 scripts/generate_status_tables_from_yaml.py [--check]
"""

import argparse
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("ERROR: PyYAML required.  pip install pyyaml")


SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
REGISTRY_DIR = REPO_ROOT / "ae-pattern-validator" / "src" / "main" / "resources" / "registry"

TLS_YAML = REGISTRY_DIR / "cr-tls.yaml"
SSH_YAML = REGISTRY_DIR / "cr-ssh.yaml"
IPSEC_YAML = REGISTRY_DIR / "cr-ipsec.yaml"
KERBEROS_YAML = REGISTRY_DIR / "cr-kerberos.yaml"
DNSSEC_YAML = REGISTRY_DIR / "cr-dnssec.yaml"

PROTOCOL_STATUS_MD = REPO_ROOT / "cryptographic-protocol-status.md"
TLS_CIPHER_SUITES_MD = REPO_ROOT / "cryptographic-tls-cipher-suites.md"
REGISTRY_README_MD = REGISTRY_DIR / "README.md"


# ── Status rendering ──────────────────────────────────────────────────────────

# Mapping from YAML status value to display glyph + label.
BSI_STATUS_DISPLAY = {
    "recommended":  "✅ Recommended",
    "approved":     "✓ Approved",
    "conditional":  "⚠ Conditional",
    "transitional": "🔜 Transitional",
    "deprecated":   "❌ Deprecated",
    "disallowed":   "🚫 Disallowed",
    "broken":       "💥 Broken",
    "not recommended": "⊖ Not recommended",
    "pending":      "⏳ Pending",
    "ambiguous":    "◌ Ambiguous",
    "not addressed": "— Not addressed",
}

NIST_STATUS_DISPLAY = {
    "recommended":  "✅ Recommended",
    "approved":     "✓ Approved",
    "conditional":  "⚠ Conditional",
    "transitional": "🔜 Transitional",
    "deprecated":   "❌ Deprecated",
    "disallowed":   "🚫 Disallowed",
    "broken":       "💥 Broken",
    "not recommended": "⊖ Not recommended",
    "pending":      "⏳ Pending",
    "ambiguous":    "◌ Ambiguous",
    "not addressed": "— Not addressed",
}

IETF_LEVEL_DISPLAY = {
    "must":       "✅ MUST",
    "must-":      "⚠ MUST-",
    "should":     "✓ SHOULD",
    "may":        "◯ MAY",
    "should-not": "❌ SHOULD NOT",
    "must-not":   "🚫 MUST NOT",
}


_CURRENT_YEAR = __import__("datetime").date.today().year
_URGENCY_HORIZON_YEARS = 1   # bold if deadline is within current_year + this many years


def _format_use_up_to(value: str) -> str:
    """Bold the year when the deadline is at most _URGENCY_HORIZON_YEARS away
    (already expired, expires this year, or expires next year). The "+" suffix
    on durable horizons (e.g. "2032+") strips before integer parsing and is
    preserved verbatim in the output."""
    s = str(value)
    bare = s.rstrip("+")
    try:
        year = int(bare)
    except ValueError:
        return s
    if year <= _CURRENT_YEAR + _URGENCY_HORIZON_YEARS:
        return f"**{s}**"
    return s


def composite_bsi(entry: dict) -> dict | None:
    """Read a composite entry's BSI posture. BSI was migrated into the nested
    `authorities:` map (per-authority migration); fall back to the legacy
    top-level `bsi:` block for any not-yet-migrated entries."""
    auth = (entry.get("authorities") or {}).get("bsi")
    return auth if auth else entry.get("bsi")


def render_bsi(entry: dict) -> str:
    bsi = composite_bsi(entry)
    if not bsi:
        return "—"
    glyph = BSI_STATUS_DISPLAY.get(bsi["status"], bsi["status"])
    parts = [glyph]
    if "useUpTo" in bsi and bsi["status"] == "not recommended":
        parts.append(f"(recommended until {bsi['useUpTo']})")
    elif "useUpTo" in bsi:
        parts.append(f"(use up to {_format_use_up_to(bsi['useUpTo'])})")
    requires = bsi.get("requires")
    if requires:
        parts.append(f"— requires {requires}")
    return " ".join(parts)


def composite_nist(entry: dict) -> dict | None:
    """Read a composite entry's NIST posture. NIST was migrated into the nested
    `authorities:` map (per-authority migration); fall back to the legacy
    top-level `nist:` block for any not-yet-migrated entries."""
    auth = (entry.get("authorities") or {}).get("nist")
    return auth if auth else entry.get("nist")


def render_nist(entry: dict) -> str:
    nist = composite_nist(entry)
    if not nist:
        return "—"
    glyph = NIST_STATUS_DISPLAY.get(nist["status"], nist["status"])
    return glyph


def render_ietf(entry: dict) -> str:
    """Render the IETF column. For IPsec entries with both an `ietf:` block (ESP
    data plane, RFC 8221) and an `ietfIkev2:` block (IKEv2 control plane,
    RFC 8247), render both levels side-by-side."""
    # IETF postures migrated into the nested authorities map (`ietf`, `ietf-ikev2`);
    # fall back to legacy top-level blocks for any not-yet-migrated entries.
    auth = entry.get("authorities") or {}
    ietf = auth.get("ietf") or entry.get("ietf")
    ikev2 = auth.get("ietf-ikev2") or entry.get("ietfIkev2")
    if not ietf and not ikev2:
        return "—"

    def _levels(block: dict) -> str:
        """The keyword of a block; with `processing`, the keywords for signing and for validation."""
        text = IETF_LEVEL_DISPLAY.get(block.get("term"), block.get("term"))
        processing = block.get("processing")
        if processing:
            return f"signing {text}, validation {IETF_LEVEL_DISPLAY.get(processing.get('term'), processing.get('term'))}"
        return text

    def _one(block: dict) -> str:
        level = block.get("term")
        src = short_ietf_source(block["source"])
        implementation = block.get("implementation")
        if level and implementation:
            # the source states the use and the requirement to implement separately
            return f"Use: {_levels(block)}<br>Implement: {_levels(implementation)} ({src})"
        if level:
            return f"{IETF_LEVEL_DISPLAY.get(level, level)} ({src})"
        # no keyword in the RFC: the registry status (ambiguous, deprecated) is shown
        if block.get("status"):
            return f"{BSI_STATUS_DISPLAY.get(block['status'], block['status'])} ({src})"
        return f"({src})"

    if ietf and ikev2:
        return f"ESP: {_one(ietf)}<br>IKEv2: {_one(ikev2)}"
    if ietf:
        return _one(ietf)
    return _one(ikev2)


def short_ietf_source(source: str) -> str:
    # "RFC 9142 §3.1.1" -> "§3.1.1" if leading RFC matches default; else full string.
    return source


def cite_bsi_source(entry: dict) -> str:
    bsi = composite_bsi(entry)
    return bsi["source"] if bsi else ""


def cite_nist_source(entry: dict) -> str:
    nist = composite_nist(entry)
    return nist["source"] if nist else ""


# ── YAML loading ──────────────────────────────────────────────────────────────

def load_entries(path: Path) -> list:
    with path.open() as f:
        data = yaml.safe_load(f)
    entries = data.get("entries", [])
    # Registry-namespace identity (iana, tcg) moved under `registries:`; hoist it back
    # onto the entry so downstream `e["iana"]`/`e["tcg"]` reads keep working.
    for e in entries:
        reg = e.get("registries")
        if isinstance(reg, dict):
            for k in ("iana", "tcg"):
                if k in reg and k not in e:
                    e[k] = reg[k]
    return entries


# ── Table builders ────────────────────────────────────────────────────────────

def by_subtype(entries: list, subtype: str) -> list:
    return [e for e in entries if e.get("subType") == subtype]


def render_ssh_table(entries: list, subtype: str) -> str:
    rows = by_subtype(entries, subtype)
    lines = ["| Algorithm | IETF | NIST | BSI | Notes |",
             "|:---|:---|:---|:---|:---|"]
    for e in rows:
        notes_str = "; ".join(e.get("remarks", []))
        lines.append(
            f"| `{e['id']}` | {render_ietf(e)} | {render_nist(e)} | {render_bsi(e)} | {notes_str} |"
        )
    return "\n".join(lines)


def render_ipsec_dh_table(entries: list) -> str:
    rows = by_subtype(entries, "ipsecDhGroup")
    lines = ["| Group | Description | IETF | NIST | BSI |",
             "|:---|:---|:---|:---|:---|"]
    for e in rows:
        description = entry_description(e) or ", ".join(e.get("components", []))
        lines.append(
            f"| `{e['id']}` | {description} | {render_ietf(e)} | {render_nist(e)} | {render_bsi(e)} |"
        )
    return "\n".join(lines)


def render_ipsec_esp_table(entries: list) -> str:
    rows = by_subtype(entries, "espTransform")
    lines = ["| Transform | IETF (ESP / IKEv2) | NIST | BSI | Notes |",
             "|:---|:---|:---|:---|:---|"]
    for e in rows:
        notes_str = "; ".join(e.get("remarks", []))
        lines.append(
            f"| `{e['id']}` | {render_ietf(e)} | {render_nist(e)} | {render_bsi(e)} | {notes_str} |"
        )
    return "\n".join(lines)


def render_ipsec_auth_table(entries: list) -> str:
    rows = by_subtype(entries, "ipsecIntegrity")
    lines = ["| Algorithm | IETF | NIST | BSI | Notes |",
             "|:---|:---|:---|:---|:---|"]
    for e in rows:
        notes_str = "; ".join(e.get("remarks", []))
        lines.append(
            f"| `{e['id']}` | {render_ietf(e)} | {render_nist(e)} | {render_bsi(e)} | {notes_str} |"
        )
    return "\n".join(lines)


def render_kerberos_table(entries: list) -> str:
    """Single Kerberos table covering enc-types, integrity, and PKINIT KEX —
    a Mechanism column distinguishes the three sub-types."""
    sub_label = {
        "krbEncType":   "Encryption",
        "krbIntegrity": "Integrity (MAC)",
        "krbKex":       "Key exchange (PKINIT)",
    }
    lines = ["| Mechanism | Algorithm | IETF | NIST | BSI | Notes |",
             "|:---|:---|:---|:---|:---|:---|"]
    for e in entries:
        mech = sub_label.get(e.get("subType"), e.get("subType", ""))
        notes_str = entry_description(e)
        if e.get("remarks"):
            extras = "; ".join(e["remarks"])
            notes_str = f"{notes_str}; {extras}" if notes_str else extras
        lines.append(
            f"| {mech} | `{e['id']}` | {render_ietf(e)} | {render_nist(e)} | {render_bsi(e)} | {notes_str} |"
        )
    return "\n".join(lines)


def render_dnssec_zone_table(entries: list) -> str:
    rows = by_subtype(entries, "dnssecAlgorithm")
    lines = ["| Algorithm | Description | IETF | NIST | BSI | Notes |",
             "|:---|:---|:---|:---|:---|:---|"]
    for e in rows:
        notes_str = "; ".join(e.get("remarks", []))
        lines.append(
            f"| `{e['id']}` | {entry_description(e)} | {render_ietf(e)} | {render_nist(e)} | {render_bsi(e)} | {notes_str} |"
        )
    return "\n".join(lines)


def render_dnssec_tsig_table(entries: list) -> str:
    rows = by_subtype(entries, "dnssecTsig")
    lines = ["| Algorithm | IETF | NIST | BSI | Notes |",
             "|:---|:---|:---|:---|:---|"]
    for e in rows:
        notes_str = "; ".join(e.get("remarks", []))
        lines.append(
            f"| `{e['id']}` | {render_ietf(e)} | {render_nist(e)} | {render_bsi(e)} | {notes_str} |"
        )
    return "\n".join(lines)


# ── TLS overlay tables (replicates §12, §13 in cryptographic-tls-cipher-suites.md) ──

def has_pfs(suite_id: str) -> bool:
    """Derive Perfect Forward Secrecy from a TLS cipher suite ID.
    Suites carrying ephemeral DH (DHE / ECDHE) provide PFS; static DH/ECDH and
    RSA key transport do not. Convention is reliable for the standard
    `TLS_<KEX>_<AUTH>_WITH_...` naming.
    """
    # Drop the leading "TLS_" and inspect the kex/auth fragment up to "_WITH_"
    # Examples that have PFS: ECDHE_*, DHE_*, ECDHE_PSK, DHE_PSK
    # Examples that don't:    RSA, RSA_PSK, ECDH_*, DH_*, PSK
    return "ECDHE" in suite_id or "DHE" in suite_id


def first_reference(entry: dict) -> str:
    """Return the primary IANA reference (first in the list), or empty string."""
    refs = entry.get("iana", {}).get("references", [])
    return refs[0]["ref"] if refs else ""


def entry_description(entry: dict) -> str:
    """Return the human-readable description for an entry.

    Priority:
      1. explicit `description:` field
      2. first remark (fallback for entries that haven't been backfilled)
      3. empty string
    """
    if entry.get("description"):
        return entry["description"]
    remarks = entry.get("remarks") or []
    if remarks:
        return remarks[0]
    return ""


def entry_short_label(entry: dict) -> str:
    """Strip the registry prefix from the entry's id for column rendering.
    e.g. `tls-group:secp256r1` → `secp256r1`, `ipsec-dh:group19` → `group19`,
    bare ids passed through unchanged.
    """
    raw = entry["id"]
    for prefix in ("tls-group:", "tls-sig:", "ipsec-dh:", "ipsec-esp:", "ipsec-auth:"):
        if raw.startswith(prefix):
            return raw[len(prefix):]
    return raw


def render_tls_bsi_cipher_suite_group(entries: list, table_label: str,
                                      pfs_column: bool = False) -> str:
    """Render a BSI cipher-suite table for entries whose bsi.source contains
    the table_label. The Spec column is populated from iana.references[0].ref.
    Set pfs_column=True for §12.4 (PSK) where Perfect Forward Secrecy varies
    per row.
    """
    rows = []
    for e in entries:
        if e.get("subType") != "cipherSuite":
            continue
        bsi = composite_bsi(e)
        if not bsi:
            continue
        if table_label not in bsi.get("source", ""):
            continue
        rows.append(e)
    rows.sort(key=lambda e: e["iana"]["value"])

    if pfs_column:
        header = "| Cipher suite | IANA | Spec | Use up to | PFS |"
        sep    = "|:---|:---|:---|:---|:---:|"
    else:
        header = "| Cipher suite | IANA | Spec | Use up to |"
        sep    = "|:---|:---|:---|:---|"
    lines = [header, sep]
    for e in rows:
        spec = first_reference(e)
        use = _format_use_up_to(composite_bsi(e).get("useUpTo", ""))
        if pfs_column:
            pfs = "✓" if has_pfs(e["id"]) else "✗"
            lines.append(f"| `{e['id']}` | `{e['iana']['value']}` | {spec} | {use} | {pfs} |")
        else:
            lines.append(f"| `{e['id']}` | `{e['iana']['value']}` | {spec} | {use} |")
    return "\n".join(lines)


def render_tls_bsi_groups_table(entries: list, table_label: str | None = None) -> str:
    """Render BSI groups table; optionally filter by a substring of bsi.source
    (e.g., "Table 6" for TLS 1.2 groups, "Table 10" for TLS 1.3 groups). Groups
    listed in both tables are emitted in either filter."""
    rows = []
    for e in entries:
        if e.get("subType") != "supportedGroup":
            continue
        bsi = composite_bsi(e)
        if not bsi:
            continue
        if table_label and table_label not in bsi.get("source", ""):
            continue
        rows.append(e)
    rows.sort(key=lambda e: int(e["iana"]["value"]))
    lines = ["| Group | Description | IANA | Spec | Use up to |",
             "|:---|:---|:---|:---|:---|"]
    for e in rows:
        name = entry_short_label(e)
        description = entry_description(e)
        spec = first_reference(e)
        use = _format_use_up_to(composite_bsi(e).get("useUpTo", ""))
        lines.append(f"| `{name}` | {description} | {e['iana']['value']} | {spec} | {use} |")
    return "\n".join(lines)


def render_tls_bsi_sigs_table(entries: list, sigalg_cert: bool = False) -> str:
    """Render BSI signature-scheme table.
    sigalg_cert=True  -> filter to entries from Table 12 (PKCS#1 v1.5 set);
    sigalg_cert=False -> filter to entries from Table 11.
    """
    rows = []
    for e in entries:
        if e.get("subType") != "signatureScheme":
            continue
        bsi = composite_bsi(e)
        if not bsi:
            continue
        is_cert = "Table 12" in bsi.get("source", "")
        if sigalg_cert != is_cert:
            continue
        rows.append(e)
    rows.sort(key=lambda e: e["iana"]["value"])
    lines = ["| Signature algorithm | IANA | Spec | Use up to |",
             "|:---|:---|:---|:---|"]
    for e in rows:
        name = e["id"].replace("tls-sig:", "")
        spec = first_reference(e)
        use = _format_use_up_to(composite_bsi(e).get("useUpTo", ""))
        lines.append(f"| `{name}` | `{e['iana']['value']}` | {spec} | {use} |")
    return "\n".join(lines)


def render_tls_nist_cipher_suites_section(entries: list, section: str) -> str:
    """Render NIST cipher-suite table for entries whose nist.source contains section."""
    rows = []
    for e in entries:
        if e.get("subType") != "cipherSuite":
            continue
        nist = composite_nist(e)
        if not nist:
            continue
        if section not in nist.get("source", ""):
            continue
        rows.append(e)
    rows.sort(key=lambda e: e["iana"]["value"])
    lines = ["| Cipher suite | IANA | Spec | Available in |",
             "|:---|:---|:---|:---|"]
    for e in rows:
        spec = first_reference(e)
        # Available-in column comes from protocolVersions plus the “interop only” trailing note
        pv = " / ".join(f"TLS {v}" for v in e.get("protocolVersions", []))
        if "interop only" in composite_nist(e).get("source", ""):
            pv = "TLS 1.0 / 1.1 / 1.2 (interop only)"
        lines.append(f"| `{e['id']}` | `{e['iana']['value']}` | {spec} | {pv} |")
    return "\n".join(lines)


def render_tls13_cipher_suites_simple(entries: list) -> str:
    """Render the small TLS 1.3 cipher-suite table (BSI §12.11 / NIST §13.3)."""
    rows = [e for e in entries if e.get("subType") == "cipherSuite" and "1.3" in e.get("protocolVersions", [])]
    rows.sort(key=lambda e: e["iana"]["value"])
    lines = ["| Cipher suite | IANA | NIST | BSI |",
             "|:---|:---|:---|:---|"]
    for e in rows:
        lines.append(
            f"| `{e['id']}` | `{e['iana']['value']}` | {render_nist(e)} | {render_bsi(e)} |"
        )
    return "\n".join(lines)


# ── Registry category distribution ──────────────────────────────────────────

# Single source of truth for registry-file discovery: glob every cr-*.yaml.
# The category/lifecycle loops below filter to `type == "algorithm"`, so composite
# files contribute nothing; a newly added registry file is picked up automatically.
REGISTRY_YAML_FILES = sorted(p.name for p in REGISTRY_DIR.glob("cr-*.yaml"))


def render_category_distribution() -> str:
    """Build a markdown table summarising YAML algorithm entries by category.

    Counts entries (not markdown rows) per `category:` value and aggregates
    by top-level branch. Unannotated entries (when annotation is incomplete)
    are reported as a separate `(unannotated)` row.
    """
    from collections import Counter
    counts: Counter = Counter()
    total_algorithms = 0
    unannotated = 0
    for fname in REGISTRY_YAML_FILES:
        for entry in load_entries(REGISTRY_DIR / fname):
            if entry.get("type") != "algorithm":
                continue
            total_algorithms += 1
            cat = entry.get("category")
            if cat is None:
                unannotated += 1
            else:
                counts[cat] += 1

    # Group by top-level branch, preserving spec order. Two sentinel
    # pseudo-branches appear at the end: `unspecific` for polysemous
    # identifiers (umbrella aliases) and `unknown` for identifiers without a
    # standard cryptographic mapping.
    BRANCH_ORDER = [
        "symmetric", "hash", "mac", "asymmetric", "hpke",
        "curve", "kdf", "framework", "rng", "padding", "composite",
        "unspecific", "unknown",
    ]
    grouped: dict[str, list[tuple[str, int]]] = {b: [] for b in BRANCH_ORDER}
    for cat, n in counts.items():
        top = cat.split("/", 1)[0]
        grouped.setdefault(top, []).append((cat, n))

    lines = [
        "| Category | Count |",
        "|:---|---:|",
    ]
    annotated_total = 0
    for branch in BRANCH_ORDER:
        rows = sorted(grouped.get(branch, []), key=lambda t: t[0])
        if not rows:
            continue
        for cat, n in rows:
            lines.append(f"| `{cat}` | {n} |")
            annotated_total += n
    # Surface any unexpected branch values (would indicate vocabulary drift)
    for branch in sorted(set(grouped) - set(BRANCH_ORDER)):
        for cat, n in sorted(grouped[branch], key=lambda t: t[0]):
            lines.append(f"| `{cat}` _(unknown branch)_ | {n} |")
            annotated_total += n
    if unannotated:
        lines.append(f"| _(unannotated)_ | {unannotated} |")
    lines.append(f"| **Total** | **{total_algorithms}** |")
    lines.append("")
    n_unspecific = sum(n for _, n in grouped.get("unspecific", []))
    n_unknown = sum(n for _, n in grouped.get("unknown", []))
    lines.append(
        f"_Computed from `cr-*.yaml` algorithm entries. "
        f"{annotated_total}/{total_algorithms} annotated "
        f"({n_unspecific} use the `\"unspecific\"` sentinel, "
        f"{n_unknown} use the `\"unknown\"` sentinel); "
        f"see [`management/registry-category-taxonomy.md`](../../../../../management/registry-category-taxonomy.md) for the controlled vocabulary._"
    )
    return "\n".join(lines)


def render_lifecycle_distribution() -> str:
    """Build a markdown table summarising YAML algorithm entries by lifecycle.

    Parallel to render_category_distribution: counts entries per `lifecycle:`
    value and reports sentinel counts separately.
    """
    from collections import Counter
    counts: Counter = Counter()
    total_algorithms = 0
    unannotated = 0
    for fname in REGISTRY_YAML_FILES:
        for entry in load_entries(REGISTRY_DIR / fname):
            if entry.get("type") != "algorithm":
                continue
            total_algorithms += 1
            lc = entry.get("lifecycle")
            if lc is None:
                unannotated += 1
            else:
                counts[lc] += 1

    LIFECYCLE_ORDER = [
        "standardised", "draft", "selected", "candidate",
        "withdrawn", "broken", "legacy",
        "unspecific", "unknown",
    ]

    lines = [
        "| Lifecycle | Count |",
        "|:---|---:|",
    ]
    annotated_total = 0
    for lc in LIFECYCLE_ORDER:
        n = counts.get(lc, 0)
        if n == 0:
            continue
        lines.append(f"| `{lc}` | {n} |")
        annotated_total += n
    for lc in sorted(set(counts) - set(LIFECYCLE_ORDER)):
        lines.append(f"| `{lc}` _(unknown vocab value)_ | {counts[lc]} |")
        annotated_total += counts[lc]
    if unannotated:
        lines.append(f"| _(unannotated)_ | {unannotated} |")
    lines.append(f"| **Total** | **{total_algorithms}** |")
    lines.append("")
    n_unspecific = counts.get("unspecific", 0)
    n_unknown = counts.get("unknown", 0)
    lines.append(
        f"_Computed from `cr-*.yaml` algorithm entries. "
        f"{annotated_total}/{total_algorithms} annotated "
        f"({n_unspecific} use the `\"unspecific\"` sentinel, "
        f"{n_unknown} use the `\"unknown\"` sentinel); "
        f"see [`management/registry-lifecycle-taxonomy.md`](../../../../../management/registry-lifecycle-taxonomy.md) for the controlled vocabulary._"
    )
    return "\n".join(lines)


# ── PQC lifecycle counts (cryptographic-algorithms.md) ──────────────────────

TEST_REPORT_MD = REPO_ROOT / "management" / "validator-test-report.md"
AUTHORITY_INCONSISTENCIES_MD = REPO_ROOT / "cryptographic-authority-inconsistencies.md"
X509_YAML = REGISTRY_DIR / "cr-x509.yaml"
PQC_YAML = REGISTRY_DIR / "cr-pqc.yaml"
ALGORITHMS_MD = REPO_ROOT / "cryptographic-algorithms.md"

# Each output row is (function-label, lifecycle-label, function-key,
# set-of-lifecycles). `function-key` is "KEM" (category == asymmetric/kem) or
# "SIG" (category startswith asymmetric/signature). Lifecycle groupings follow
# registry-lifecycle-taxonomy.md §Query Examples.
PQC_ROW_SPEC = [
    ("KEMs",       "standardised / selected", "KEM", {"standardised", "selected", "draft"}),
    ("KEMs",       "candidate / broken",      "KEM", {"candidate", "broken", "withdrawn", "legacy"}),
    ("Signatures", "standardised",            "SIG", {"standardised"}),
    ("Signatures", "selected / draft",        "SIG", {"selected", "draft"}),
    ("Signatures", "candidate",               "SIG", {"candidate"}),
    ("Signatures", "broken",                  "SIG", {"broken", "withdrawn", "legacy"}),
]


def _pqc_instantiation_count(entry: dict) -> int:
    """Number of distinct parameter-set instantiations an entry defines in the
    YAML, used as the counting unit for the PQC lifecycle table.

    An instantiation is counted only when it is expressed in the entry's own
    parameter vocabulary — the raw size of ``oidMap`` is NOT a usable proxy since
    the 2026-08 OID coverage audit: vendor arcs enumerate OID leaves (SNOVA 68,
    MQOM 60, FrodoKEM 6 for 3 parameter sets) and duplicate the same parameter
    set under BouncyCastle and OQS names.

    Rule (first match wins):
      1. distinct OID-bearing instantiations spelled in declared parameter values:
           - ``oidMap`` keys whose dash-separated tokens all match a declared
             parameter value of the entry (e.g. ``SHA2-128s``, ``512-90s``)
           - parameter values that carry their own ``oid``/``oids`` (e.g. ML-KEM 512)
         counted as one set of patterns (a value and a key never coincide)
      2. len(parameterSet parameter.values) — explicit parameter-set enumeration
      3. len(first enumerated parameter.values)
      4. 1                                  — single, unparameterised instantiation
    """
    params = entry.get("parameters") or []
    declared = set()
    for p in params:
        for v in p.get("values") or []:
            val = v.get("value") if isinstance(v, dict) else v
            if val is not None:
                declared.add(str(val).lower())

    instantiations: set[str] = set()
    for key in (entry.get("oidMap") or {}):
        tokens = str(key).split("-")
        if tokens and all(t.lower() in declared for t in tokens):
            instantiations.add(str(key).lower())
    for p in params:
        for v in p.get("values") or []:
            if isinstance(v, dict) and (v.get("oid") or v.get("oids")):
                instantiations.add(str(v.get("value")).lower())
    if instantiations:
        return len(instantiations)

    for p in params:
        if p.get("name") == "parameterSet" and p.get("values"):
            return len(p["values"])
    for p in params:
        if p.get("values"):
            return len(p["values"])
    return 1


def _pqc_function(entry: dict) -> str | None:
    cat = entry.get("category", "")
    if cat == "asymmetric/kem":
        return "KEM"
    if cat.startswith("asymmetric/signature"):
        return "SIG"
    return None


def render_pqc_lifecycle_counts() -> str:
    """Build the autogenerated PQC lifecycle-count table for
    cryptographic-algorithms.md from cr-pqc.yaml (the single source of truth).

    Counts parameter-set instantiations (see _pqc_instantiation_count) bucketed
    by function × lifecycle per PQC_ROW_SPEC. Composite entries (type composite,
    category composite) are excluded — they are counted in the separate
    "Composite / hybrid constructs" Summary Counts row.
    """
    entries = [e for e in load_entries(PQC_YAML) if e.get("type") == "algorithm"]

    # (function, lifecycle) -> summed instantiation count
    from collections import defaultdict
    counts: dict = defaultdict(int)
    grand = 0
    for e in entries:
        fn = _pqc_function(e)
        if fn is None:
            continue
        n = _pqc_instantiation_count(e)
        counts[(fn, e.get("lifecycle"))] += n
        grand += n

    lines = [
        "| Function | Lifecycle | Count |",
        "|:---|:---|---:|",
    ]
    accounted = 0
    for fn_label, lc_label, fn, lifecycles in PQC_ROW_SPEC:
        n = sum(v for (f, lc), v in counts.items() if f == fn and lc in lifecycles)
        accounted += n
        lines.append(f"| {fn_label} | {lc_label} | {n} |")

    # Any (function, lifecycle) instantiations not captured by the row spec would
    # indicate a new lifecycle value — surface them rather than silently drop.
    leftover = grand - accounted
    if leftover:
        lines.append(f"| PQC | other (update PQC_ROW_SPEC) | {leftover} |")

    lines.append(f"| **Total** | parameter-set instantiations | **{grand}** |")
    lines.append("")
    lines.append(
        "_Autogenerated from `ae-pattern-validator/.../registry/cr-pqc.yaml` by "
        "`scripts/generate_status_tables_from_yaml.py`; counts parameter-set "
        "instantiations bucketed by `category × lifecycle` "
        "(see [`management/registry-lifecycle-taxonomy.md`](management/registry-lifecycle-taxonomy.md)). "
        "An instantiation is counted only when it is spelled in the entry's own "
        "parameter vocabulary (an OID-bearing parameter value, or an `oidMap` key "
        "composed of declared parameter values such as `SHA2-128s` or `512-90s`); "
        "vendor OID arcs that enumerate leaves beyond the declared parameters "
        "(BouncyCastle / OQS maps added by the OID coverage audit) do not inflate it. "
        "This is the YAML-faithful view and may exceed the consolidated "
        "post-quantum rows in the Summary Counts table above, which count "
        "representative catalogue rows: the registry enumerates instantiations "
        "(e.g. Classic McEliece systematic / `f` variants, FAEST `s` / `f` × levels, "
        "the withdrawn Round 3 Kyber `90s` / Dilithium `aes` / SPHINCS+ `robust` variants) "
        "that the catalogue prose collapses._"
    )
    return "\n".join(lines)


# ── Marker substitution ───────────────────────────────────────────────────────

MARKER_RE = re.compile(
    r"(<!-- AUTOGEN:BEGIN (?P<name>[a-z0-9-]+) -->)(?:\n.*?)?\n(<!-- AUTOGEN:END (?P=name) -->)",
    re.DOTALL,
)


def substitute(text: str, sections: dict) -> tuple[str, list, list]:
    """Replace AUTOGEN sections with new content. Returns (new_text, replaced, missing)."""
    replaced = []
    found_names = set()

    def _sub(m: re.Match) -> str:
        name = m.group("name")
        found_names.add(name)
        if name not in sections:
            return m.group(0)
        replaced.append(name)
        return f"{m.group(1)}\n{sections[name]}\n{m.group(3)}"

    new_text = MARKER_RE.sub(_sub, text)
    missing = [name for name in sections if name not in found_names]
    return new_text, replaced, missing


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Regenerate status-table autogen sections from cr-*.yaml")
    parser.add_argument("--check", action="store_true",
                        help="Compare generated output with existing markdown; exit non-zero on differences")
    args = parser.parse_args()

    tls = load_entries(TLS_YAML)
    ssh = load_entries(SSH_YAML)
    ipsec = load_entries(IPSEC_YAML)
    kerberos = load_entries(KERBEROS_YAML)
    dnssec = load_entries(DNSSEC_YAML)

    sections_protocol = {
        "ssh-kex":                   render_ssh_table(ssh, "sshKex"),
        "ssh-host-auth":             render_ssh_table(ssh, "sshHostAuth"),
        "ssh-symmetric-encryption":  render_ssh_table(ssh, "sshCipher"),
        "ssh-mac":                   render_ssh_table(ssh, "sshMac"),
        "ipsec-dh-groups":           render_ipsec_dh_table(ipsec),
        "ipsec-esp-encryption":      render_ipsec_esp_table(ipsec),
        "ipsec-integrity":           render_ipsec_auth_table(ipsec),
        "kerberos":                  render_kerberos_table(kerberos),
        "dnssec-zone-signing":       render_dnssec_zone_table(dnssec),
        "dnssec-tsig":               render_dnssec_tsig_table(dnssec),
    }

    sections_tls = {
        "tls-bsi-12-2":      render_tls_bsi_cipher_suite_group(tls, "Table 3"),
        "tls-bsi-12-3":      render_tls_bsi_cipher_suite_group(tls, "Table 4"),
        "tls-bsi-12-4":      render_tls_bsi_cipher_suite_group(tls, "Table 5", pfs_column=True),
        "tls-bsi-12-5":      render_tls_bsi_groups_table(tls, "Table 6"),
        "tls-bsi-12-8":      render_tls_bsi_groups_table(tls, "Table 10"),
        "tls-bsi-12-9":      render_tls_bsi_sigs_table(tls, sigalg_cert=False),
        "tls-bsi-12-10":     render_tls_bsi_sigs_table(tls, sigalg_cert=True),
        "tls-bsi-12-11":     render_tls13_cipher_suites_simple(tls),
        "tls-nist-13-2-1":   render_tls_nist_cipher_suites_section(tls, "§3.3.1.1.1"),
        "tls-nist-13-2-2":   render_tls_nist_cipher_suites_section(tls, "§3.3.1.1.2"),
        "tls-nist-13-2-3":   render_tls_nist_cipher_suites_section(tls, "§3.3.1.1.3"),
        "tls-nist-13-2-4":   render_tls_nist_cipher_suites_section(tls, "§3.3.1.1.4"),
        "tls-nist-13-2-5":   render_tls_nist_cipher_suites_section(tls, "§3.3.1.1.5"),
        "tls-nist-13-3":     render_tls_nist_cipher_suites_section(tls, "§3.3.1.2"),
    }

    import autogen_derived as derived
    registry = derived.load_registry()
    x509 = load_entries(X509_YAML)
    sections_tls.update({
        "tls-decomposition-13":        derived.render_tls13_suites(tls),
        "tls-decomposition-12-ecdhe":  derived.render_tls12_suites(tls, "ecdhe"),
        "tls-decomposition-12-ecdh":   derived.render_tls12_suites(tls, "ecdh"),
        "tls-decomposition-12-dhe":    derived.render_tls12_suites(tls, "dhe"),
        "tls-decomposition-12-rsa":    derived.render_tls12_suites(tls, "rsa"),
        "tls-decomposition-12-psk":    derived.render_tls12_suites(tls, "psk"),
        "tls-decomposition-groups":    derived.render_tls_named(tls, "supportedGroup", "Group"),
        "tls-decomposition-sigs":      derived.render_tls_named(tls, "signatureScheme", "Scheme"),
        "composite-summary":           derived.render_composite_summary(registry),
        "ssh-decomposition-kex":       derived.render_composite_list(ssh, "sshKex"),
        "ssh-decomposition-host-auth": derived.render_composite_list(ssh, "sshHostAuth"),
        "ssh-decomposition-cipher":    derived.render_composite_list(ssh, "sshCipher"),
        "ssh-decomposition-mac":       derived.render_composite_list(ssh, "sshMac"),
        "ipsec-decomposition-dh":      derived.render_composite_list(ipsec, "ipsecDhGroup"),
        "ipsec-decomposition-esp":     derived.render_composite_list(ipsec, "espTransform"),
        "ipsec-decomposition-auth":    derived.render_composite_list(ipsec, "ipsecIntegrity"),
        "x509-decomposition":          derived.render_x509_composites(x509),
    })

    sections_test_report = {
        "registry-statistics":         derived.render_registry_statistics(registry),
        "tested-instance-patterns":    derived.render_tested_patterns("INSTANCE", registry),
        "tested-template-patterns":    derived.render_tested_patterns("TEMPLATE", registry),
    }

    sections_authority = {
        "authority-divergence-summary": derived.render_divergence_summary(),
        **derived.render_divergence_sections(),
        **derived.render_improvement_sections(registry),
    }

    sections_registry = {
        "registry-category-distribution": render_category_distribution(),
        "registry-lifecycle-distribution": render_lifecycle_distribution(),
    }

    sections_algorithms = {
        "pqc-lifecycle-counts": render_pqc_lifecycle_counts(),
        "summary-counts": derived.render_summary_counts(),
        "pattern-type-counts": derived.render_pattern_type_counts(),
    }

    overall_ok = True
    for path, sections in [(PROTOCOL_STATUS_MD, sections_protocol),
                           (TLS_CIPHER_SUITES_MD, sections_tls),
                           (REGISTRY_README_MD, sections_registry),
                           (ALGORITHMS_MD, sections_algorithms),
                           (TEST_REPORT_MD, sections_test_report),
                           (AUTHORITY_INCONSISTENCIES_MD, sections_authority)]:
        original = path.read_text()
        new_text, replaced, missing = substitute(original, sections)

        if missing:
            # A section without its marker pair is never written, so the document would go stale silently.
            print(f"  ERROR: {path.name}: {len(missing)} sections produced but no marker found:", file=sys.stderr)
            for name in missing:
                print(f"    - {name}", file=sys.stderr)
            overall_ok = False

        if args.check:
            if new_text == original:
                print(f"  {path.name} is up to date ({len(replaced)} autogen sections checked).")
            else:
                print(f"  ERROR: {path.name} is out of date! Re-run without --check.", file=sys.stderr)
                overall_ok = False
        else:
            if new_text != original:
                path.write_text(new_text)
                print(f"  {path.name}: updated ({len(replaced)} autogen sections).")
            else:
                print(f"  {path.name}: no changes ({len(replaced)} autogen sections checked).")

    sys.exit(0 if overall_ok else 1)


if __name__ == "__main__":
    main()
