"""Command line entry point and text report."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

from . import __version__
from .der import EXCHANGE, KEY, SIGNATURE
from .scanner import Finding, scan

HEADINGS = [
    (EXCHANGE, "KEY EXCHANGE AND ENCRYPTION", "traffic recorded today can be read later"),
    (KEY, "KEYS AND CERTIFICATES", "public-key material, usable for either"),
    (SIGNATURE, "SIGNATURES", "forgeable once the algorithm breaks"),
]
COLORS = {EXCHANGE: "31", KEY: "33", SIGNATURE: "36"}


def _paint(text: str, code: str, on: bool) -> str:
    return "\033[%sm%s\033[0m" % (code, text) if on else text


def render(findings: List[Finding], scanned: int, color: bool) -> str:
    out = []
    if not findings:
        out.append("No quantum-breakable public-key crypto found in %d files." % scanned)
        out.append("This is a pattern search: it cannot see what a library does internally.")
        return "\n".join(out)
    width = min(max(len("%s:%d" % (f.path, f.line)) for f in findings), 44)
    for group, title, note in HEADINGS:
        items = [f for f in findings if f.group == group]
        if not items:
            continue
        out.append("%s  %s" % (_paint(title, "1;" + COLORS[group], color), _paint(note, "2", color)))
        for f in items:
            where = "%s:%d" % (f.path, f.line)
            out.append("  %s  %s" % (where.ljust(width), f.label))
        out.append("")
    files = len({f.path for f in findings})
    counts = ", ".join("%d %s" % (sum(1 for f in findings if f.group == g), name)
                       for g, name in ((EXCHANGE, "exchange"), (KEY, "keys"), (SIGNATURE, "signatures"))
                       if any(f.group == g for f in findings))
    out.append("%d %s in %d %s (%s). %d %s scanned." % (
        len(findings), "finding" if len(findings) == 1 else "findings", files,
        "file" if files == 1 else "files", counts, scanned, "file" if scanned == 1 else "files"))
    return "\n".join(out)


SARIF_LEVEL = {EXCHANGE: "error", KEY: "warning", SIGNATURE: "note"}


def to_sarif(findings: List[Finding]) -> dict:
    """SARIF 2.1.0 log, accepted by GitHub code scanning (github/codeql-action/upload-sarif)."""
    rules = sorted({f.rule for f in findings})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "qday", "version": __version__, "informationUri": "https://github.com/MikeFTV/qday",
                "rules": [{"id": r, "shortDescription": {"text": r}} for r in rules]}},
            "results": [{
                "ruleId": f.rule,
                "level": SARIF_LEVEL[f.group],
                "message": {"text": f.label},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path.replace(os.sep, "/")},
                    "region": {"startLine": f.line}}}],
            } for f in findings],
        }],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="qday",
        description="List the places in a folder that use public-key crypto a quantum computer would break "
                    "(RSA, elliptic curves, Diffie-Hellman, DSA).")
    ap.add_argument("paths", nargs="*", default=["."], help="folders or files to scan (default: .)")
    ap.add_argument("--json", action="store_true", help="print the findings as JSON")
    ap.add_argument("--sarif", action="store_true",
                    help="print a SARIF 2.1.0 log (for GitHub code scanning)")
    ap.add_argument("--fail", action="store_true", help="exit with status 1 when something is found")
    ap.add_argument("--deps", action="store_true", help="also scan node_modules, vendor, .venv and similar")
    ap.add_argument("--ignore", action="append", default=[], metavar="GLOB",
                    help="skip files matching this pattern (repeatable)")
    ap.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    ap.add_argument("--version", action="version", version="qday " + __version__)
    args = ap.parse_args(argv)

    for p in args.paths:
        if not os.path.exists(p):
            print("qday: no such path: %s" % p, file=sys.stderr)
            return 2

    findings, scanned = scan(args.paths, args.ignore, args.deps)
    if args.sarif:
        print(json.dumps(to_sarif(findings), indent=2))
    elif args.json:
        print(json.dumps({"scanned": scanned, "findings": [f.as_dict() for f in findings]}, indent=2))
    else:
        color = args.color == "always" or (args.color == "auto" and sys.stdout.isatty()
                                           and "NO_COLOR" not in os.environ)
        print(render(findings, scanned, color))
    return 1 if (args.fail and findings) else 0
