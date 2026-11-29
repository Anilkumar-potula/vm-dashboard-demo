#!/usr/bin/env python3
"""Validation check 6: every figure in a generated report must exist in the metrics file.

Run this on the report a Claude skill writes, before anyone shares it. Dates are
ignored. Any other number that does not appear in the metrics file is listed and
the check fails, so a rounded, estimated or invented figure cannot reach leadership.
Numbers a person adds on purpose (for example "rotated within 6 hours") can be
allowed with --allow.

Usage:  python3 check_report.py report.md out/metrics_2026-11-27.json [--allow 6,5]
"""
import json
import re
import sys


def numbers_in(obj, acc):
    if isinstance(obj, dict):
        for v in obj.values():
            numbers_in(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            numbers_in(v, acc)
    elif isinstance(obj, bool):
        pass
    elif isinstance(obj, (int, float)):
        acc.add(str(obj).rstrip("0").rstrip(".") if isinstance(obj, float) else str(obj))
    elif isinstance(obj, str):
        for n in re.findall(r"\d+(?:\.\d+)?", obj):
            acc.add(n)
    return acc


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    report = open(sys.argv[1]).read()
    allowed = numbers_in(json.load(open(sys.argv[2])), set())
    if "--allow" in sys.argv:
        allowed |= set(sys.argv[sys.argv.index("--allow") + 1].split(","))
    text = re.sub(r"\d{4}-\d{2}-\d{2}", " ", report)                          # ISO dates
    text = re.sub(r"\b\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\b", " ", text)
    text = re.sub(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* \d{4}\b", " ", text)
    text = re.sub(r"\bP[0-3]\b|\bQ[1-4]\b|\bv\d+\b|CVE-\d+-\d+", " ", text)  # labels, not figures
    found = re.findall(r"(?<![\w.])\d+(?:\.\d+)?", text)
    unknown = sorted({n for n in found if n not in allowed}, key=float)
    if unknown:
        print("BLOCKED: figures not found in the metrics file:", ", ".join(unknown))
        sys.exit(1)
    print(f"OK: all {len(found)} figures in the report are in the metrics file.")


if __name__ == "__main__":
    main()
