#!/usr/bin/env python3
"""Structural lint for a long numbered markdown SPEC.

Finds the defects a fresh-eyes reviewer reports as findings but a machine finds
cheaper: duplicate table IDs, dangling section references, tables whose rows have
different column counts, duplicate section numbers, unbalanced code fences.

Usage:
    python3 lint_spec_structure.py SPEC.md
    python3 lint_spec_structure.py SPEC.md --prefix T --prefix R

Exit code 0 = clean, 1 = findings on stdout.

Caution: pipes are counted literally. Keep `|` out of code spans and inline text
inside tables, or a correct table is reported as inconsistent.
"""
from __future__ import annotations

import argparse
import re
import sys

SECTION_RE = re.compile(r"^(#{2,4})\s+(\d+(?:\.\d+)*)\.?\s+\S")
ROW_ID_RE = re.compile(r"^\|\s*([A-Z]{1,4}\d{1,3})\s*\|")
REF_RE = re.compile(r"\u00a7\s?(\d+(?:\.\d+)*)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument(
        "--prefix",
        action="append",
        default=[],
        help="ID prefix whose bare references must resolve, e.g. --prefix T",
    )
    args = ap.parse_args()

    with open(args.path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    problems: list[str] = []

    # 1. section numbers, and the index used by the reference check
    sections: dict[str, int] = {}
    for n, line in enumerate(lines, 1):
        m = SECTION_RE.match(line)
        if not m:
            continue
        num = m.group(2)
        if num in sections:
            problems.append(
                f"Z{n}: Abschnitt {num} doppelt (zuerst Z{sections[num]})"
            )
        else:
            sections[num] = n

    for n, line in enumerate(lines, 1):
        for ref in REF_RE.findall(line):
            if ref not in sections:
                problems.append(f"Z{n}: Verweis \u00a7{ref} hat keinen Abschnitt")

    # 2. table shape and row IDs
    row_ids: dict[str, int] = {}
    i = 0
    while i < len(lines):
        if not lines[i].lstrip().startswith("|"):
            i += 1
            continue
        j = i
        while j < len(lines) and lines[j].lstrip().startswith("|"):
            j += 1
        block = lines[i:j]
        widths = {row.count("|") for row in block}
        if len(widths) > 1:
            problems.append(
                f"Z{i + 1}: Tabelle mit ungleicher Spaltenzahl {sorted(widths)}"
            )
        for k, row in enumerate(block, start=i + 1):
            m = ROW_ID_RE.match(row)
            if not m:
                continue
            rid = m.group(1)
            if rid in row_ids:
                problems.append(f"Z{k}: ID {rid} doppelt (zuerst Z{row_ids[rid]})")
            else:
                row_ids[rid] = k
        i = j

    # 3. code fences
    fences = [n for n, line in enumerate(lines, 1) if line.lstrip().startswith("```")]
    if len(fences) % 2:
        problems.append(
            f"Code-Zaeune ungerade ({len(fences)}), letzter bei Z{fences[-1]}"
        )

    # 4. optional: bare ID references must have a definition
    for prefix in args.prefix:
        defined = {rid for rid in row_ids if re.fullmatch(prefix + r"\d{1,3}", rid)}
        pat = re.compile(r"\b(" + re.escape(prefix) + r"\d{1,3})\b")
        for n, line in enumerate(lines, 1):
            if ROW_ID_RE.match(line):
                continue
            for ref in pat.findall(line):
                if ref not in defined:
                    problems.append(f"Z{n}: Verweis {ref} hat keine Definition")

    if problems:
        print(f"{len(problems)} Befund(e) in {args.path}:")
        for problem in problems:
            print(" -", problem)
        return 1

    print(
        f"OK: {args.path} strukturell sauber "
        f"({len(sections)} Abschnitte, {len(row_ids)} IDs)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
