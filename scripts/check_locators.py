#!/usr/bin/env python3
"""Check that the locators cited in the registry exist in the cited source.

Every `source:` of an authority block in ae-pattern-validator/src/main/resources/registry/cr-*.yaml and
authorities.yaml is split into (designation, locator) pairs, for example

    "TR-02102-3 v2026-01 §3.3.1 Table 8"  ->  (TR-02102-3, §3.3.1), (TR-02102-3, Table 8)

and each locator (section, table, appendix, remark) is looked up in the extracted text of that source. A
locator that the text does not contain fails the check: it guards against citations written without the
document (sections that do not exist, tables with another number).

The source texts are not part of the repository. They are extracted from the documents in `.downloads/`
into `.scratch/source-texts/`:

    scripts/check_locators.py --extract      # PDF -> text (needs pypdf), *.txt copied
    scripts/check_locators.py --fetch-rfcs   # download the cited RFCs that have no text (rfc-editor.org)
    scripts/check_locators.py                # check; sources without a text are counted, not failed
    scripts/check_locators.py --verbose      # also list the sources without a text

Exit status: 0 when no locator is missing (or no text directory exists), 1 otherwise.
"""
import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
REGISTRY = REPO_ROOT / "ae-pattern-validator" / "src" / "main" / "resources" / "registry"
DOWNLOADS = REPO_ROOT / ".downloads"
TEXTS = REPO_ROOT / ".scratch" / "source-texts"

# (designation pattern, text file, language). The first match wins. A designation with a version the text does
# not have (for example SP 800-131A Rev 3) must not match.
SOURCES = [
    (r"TR-02102-1\b", "BSI-TR-02102-1.txt", "en"),
    (r"TR-02102-2\b", "BSI-TR-02102-2_en.txt", "en"),
    (r"TR-02102-3\b", "BSI-TR-02102-3.txt", "de"),
    (r"TR-02102-4\b", "BSI-TR-02102-4.txt", "de"),
    (r"SP 800-186\b", "NIST.SP.800-186.txt", "en"),
    (r"SP 800-52 Rev\.? 2\b", "NIST.SP.800-52r2.txt", "en"),
    (r"SP 800-131A Rev\.? 2\b", "NIST.SP.800-131Ar2.txt", "en"),
    (r"SP 800-57 Part 3\b", "NIST.SP.800-57Pt3r1.txt", "en"),
    (r"SP 800-57 Part 1 Rev\.? 5\b", "NIST.SP.800-57pt1r5.txt", "en"),
    (r"SP 800-208\b", "NIST.SP.800-208.txt", "en"),
    (r"SP 800-227\b", "NIST.SP.800-227.txt", "en"),
    (r"SP 800-56A Rev\.? 3\b", "NIST.SP.800-56Ar3.txt", "en"),
    (r"FIPS 140-3 IG\b", "FIPS-140-3-IG.txt", "en"),
    (r"IR 8547\b(?! Rev)", "NIST.IR.8547.txt", "en"),
    (r"IR 8545\b", "NIST.IR.8545.txt", "en"),
    (r"IR 8214C\b", "NIST.IR.8214C.txt", "en"),
    (r"DSP0274\b", "DSP0274_1.3.0.txt", "en"),
    (r"TCG Algorithm Registry Version 2\.0", "TCG-Algorithm-Registry-Version-2.0_pub.txt", "en"),
    (r"RFC ?(\d{4,5})\b", "rfc{0}.txt", "rfc"),
]
DESIGNATION = re.compile("|".join(f"(?:{pattern})" for pattern, _, _ in SOURCES))
NUMBER = r"[A-Z]?\d[\w.]*|[A-Z](?:\.\d+)+|[A-Z]\b"
LOCATOR = re.compile(
    rf"(?P<kind>§+|Sections?|Sec\.|Tables?|Appendix|Annex|Remarks?|Chapters?|IG)\s?"
    rf"(?P<first>{NUMBER})(?P<more>(?:(?:\s?,\s?|\s+and\s+|\s+to\s+|\s?[–-]\s?)(?:{NUMBER}))*)")
GERMAN = {"Table": "Tabelle", "Remark": "Bemerkung", "Appendix": "Anhang", "Chapter": "Kapitel"}
TOC_LINE = re.compile(r"(\.\s?){4,}\s*\d+\s*$")


def extract():
    """Write the text of every document in .downloads/ to .scratch/source-texts/."""
    import logging
    from pypdf import PdfReader
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    TEXTS.mkdir(parents=True, exist_ok=True)
    for path in sorted(DOWNLOADS.iterdir()):
        target = TEXTS / (path.stem + ".txt")
        if path.suffix.lower() == ".pdf":
            if target.exists() and target.stat().st_mtime >= path.stat().st_mtime:
                continue
            reader = PdfReader(str(path))
            pages = [f"\n===== page {no} =====\n{page.extract_text() or ''}"
                     for no, page in enumerate(reader.pages, 1)]
            target.write_text("".join(pages), encoding="utf-8")
            print(f"  extracted {path.name} ({len(reader.pages)} pages)")
        elif path.suffix.lower() == ".txt" and re.match(r"(rfc\d+|draft-)", path.name):
            shutil.copyfile(path, target)
    return 0


def fetch_rfcs():
    """Download the RFCs the registry cites and the text directory lacks. Only the RFC number is sent."""
    import urllib.request
    TEXTS.mkdir(parents=True, exist_ok=True)
    numbers = sorted({int(n) for _, _, source in source_strings() for n in re.findall(r"RFC ?(\d{4,5})\b", source)})
    for number in numbers:
        target = TEXTS / f"rfc{number}.txt"
        if target.exists():
            continue
        url = f"https://www.rfc-editor.org/rfc/rfc{number}.txt"
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                target.write_bytes(response.read())
            print(f"  fetched rfc{number}.txt")
        except OSError as error:
            print(f"  FAILED rfc{number}.txt: {error}")
    return 0


def source_strings():
    """Yield (file name, entry id, source string) for every `source` below an `authorities` mapping.

    `previous` holds superseded blocks, kept as history: their sources are not checked.
    """
    def walk(node, inside):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "previous":
                    continue
                if key == "source" and inside and isinstance(value, str):
                    yield value
                else:
                    yield from walk(value, inside or key == "authorities")
        elif isinstance(node, list):
            for item in node:
                yield from walk(item, inside)

    for path in sorted(REGISTRY.glob("cr-*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for entry in data.get("entries") or []:
            for source in walk(entry, False):
                yield path.name, entry.get("id"), source


def citations(source):
    """Split a source string into (designation, text file, language, kind, number) tuples.

    A locator belongs to the designation that precedes it; text after a colon or in brackets is commentary.
    """
    found = []
    for part in re.split(r";", source):
        part = re.sub(r"\([^)]*\)", " ", part)
        matches = list(DESIGNATION.finditer(part))
        for index, match in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(part)
            segment = part[match.end():end].split(": ")[0]
            name, language = None, None
            for pattern, file_name, lang in SOURCES:
                hit = re.fullmatch(pattern, match.group(0))
                if hit:
                    name, language = file_name.format(*hit.groups()), lang
                    break
            locators = []
            for loc in LOCATOR.finditer(segment):
                kind = {"§§": "§", "Sections": "Section", "Sec.": "Section", "Tables": "Table", "Remarks": "Remark",
                        "Chapters": "Chapter"}.get(loc.group("kind"), loc.group("kind"))
                numbers = [loc.group("first")] + re.findall(NUMBER, loc.group("more") or "")
                if re.search(r"\sto\s|[–-]", loc.group("more") or "") and len(numbers) == 2 \
                        and numbers[0].isdigit() and numbers[1].isdigit():
                    numbers = [str(n) for n in range(int(numbers[0]), int(numbers[1]) + 1)]
                locators += [(kind, number.rstrip(".")) for number in numbers]
            found.append((match.group(0), name, language, locators))
    return found


def present(lines, language, kind, number):
    """True when the text has a heading or caption for the locator."""
    esc = re.escape(number)
    if kind in ("§", "Section", "Chapter", "IG"):
        patterns = [rf"^\s*(?:Section\s|Abschnitt\s|Kapitel\s|Appendix\s|Anhang\s)?{esc}\.?\s+\S"]
        if kind == "IG":
            patterns = [rf"^\s*(?:IG\s)?{esc}\b"]
    elif kind in ("Appendix", "Annex"):
        patterns = [rf"^\s*(?:Appendix|Annex|Anhang)\s{esc}\b", rf"^\s*{esc}\.?\s+[A-Z]"]
    else:
        words = {kind, GERMAN.get(kind, kind)} if language == "de" else {kind}
        patterns = [rf"(?:{'|'.join(sorted(words))})\s{esc}\b"]
    for pattern in patterns:
        for line in lines:
            if re.search(pattern, line) and not (kind in ("§", "Section", "Chapter") and TOC_LINE.search(line)):
                return True
        if kind in ("§", "Section", "Chapter"):
            # headings that exist only in the table of contents of the extracted text
            if any(re.search(pattern, line) for line in lines):
                return True
    return False


def main():
    if "--extract" in sys.argv:
        return extract()
    if "--fetch-rfcs" in sys.argv:
        return fetch_rfcs()
    verbose = "--verbose" in sys.argv
    if not TEXTS.is_dir():
        print(f"  SKIP  no source texts in {TEXTS.relative_to(REPO_ROOT)} (run scripts/check_locators.py --extract)")
        return 0
    cache, missing, no_text = {}, defaultdict(list), defaultdict(int)
    checked = set()
    for file_name, entry, source in source_strings():
        for designation, name, language, locators in citations(source):
            path = TEXTS / name
            if not path.exists():
                no_text[designation] += 1
                continue
            if path not in cache:
                cache[path] = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for kind, number in locators:
                key = (name, kind, number)
                if key not in checked:
                    checked.add(key)
                    if not present(cache[path], language, kind, number):
                        missing[key] = []
                if key in missing:
                    missing[key].append(f"{file_name}:{entry}")
    for (name, kind, number), places in sorted(missing.items()):
        shown = ", ".join(places[:3]) + (f" (+{len(places) - 3})" if len(places) > 3 else "")
        print(f"  FAIL  {name}: {kind} {number} not found; cited by {shown}")
    print(f"  {len(checked)} distinct locators checked in {len(cache)} source texts, {len(missing)} missing; "
          f"{sum(no_text.values())} citations of {len(no_text)} sources without a text")
    if verbose:
        for designation, count in sorted(no_text.items(), key=lambda item: -item[1]):
            print(f"    no text: {designation} ({count})")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
