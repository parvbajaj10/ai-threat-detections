"""CLI: validate rules, run their embedded tests, or scan a JSONL log."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, matcher
from .validate import validate_tree

DEFAULT_RULES = Path(__file__).resolve().parent.parent.parent / "rules"


def _rules_dir(arg: str | None) -> Path:
    return Path(arg) if arg else DEFAULT_RULES


def cmd_validate(args) -> int:
    report = validate_tree(_rules_dir(args.rules), run_tests=False)
    for e in report.errors:
        print(f"ERROR {e.path}: {e.message}", file=sys.stderr)
    print(f"{len(report.rules)} rule(s) valid, {len(report.errors)} error(s)")
    return 0 if not report.errors else 1


def cmd_test(args) -> int:
    report = validate_tree(_rules_dir(args.rules), run_tests=True)
    for e in report.errors:
        print(f"ERROR {e.path}: {e.message}", file=sys.stderr)
    for f in report.test_failures:
        print(f"FAIL  {f.path}: {f.message}", file=sys.stderr)
    total = sum(len(r.get("tests", [])) for r in report.rules)
    print(f"{len(report.rules)} rule(s), {total} embedded test case(s): "
          f"{len(report.errors)} error(s), {len(report.test_failures)} failure(s)")
    return 0 if report.ok else 1


def cmd_scan(args) -> int:
    report = validate_tree(_rules_dir(args.rules), run_tests=False)
    if report.errors:
        print("refusing to scan: rules have validation errors (run `aidetect validate`)", file=sys.stderr)
        return 2
    minlevel = args.min_level
    order = ["informational", "low", "medium", "high", "critical"]
    rules = [r for r in report.rules if order.index(r["level"]) >= order.index(minlevel)]

    stream = sys.stdin if args.logfile == "-" else open(args.logfile, encoding="utf-8")
    hits = 0
    try:
        for lineno, line in enumerate(stream, 1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            for rule in rules:
                if matcher.matches(rule, event):
                    hits += 1
                    out = {"line": lineno, "rule": rule["title"], "id": rule["id"],
                           "level": rule["level"], "tags": rule.get("tags", [])}
                    print(json.dumps(out))
    finally:
        if stream is not sys.stdin:
            stream.close()
    print(f"{hits} match(es)", file=sys.stderr)
    return 1 if hits and args.fail_on_match else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aidetect",
                                description="Validate and run AI/LLM/MCP detection rules.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="schema + condition validation")
    v.add_argument("--rules")
    v.set_defaults(func=cmd_validate)

    t = sub.add_parser("test", help="validate and run every rule's embedded test cases")
    t.add_argument("--rules")
    t.set_defaults(func=cmd_test)

    s = sub.add_parser("scan", help="match rules against a JSONL event log")
    s.add_argument("logfile", help="path to a JSON-lines log, or - for stdin")
    s.add_argument("--rules")
    s.add_argument("--min-level", default="low",
                   choices=["informational", "low", "medium", "high", "critical"])
    s.add_argument("--fail-on-match", action="store_true")
    s.set_defaults(func=cmd_scan)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
