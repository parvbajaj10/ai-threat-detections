"""Validate detection rules: schema, taxonomy, condition sanity, and self-tests.

Every rule carries an embedded test block::

    tests:
      - { event: {...}, expect: true  }   # a true positive that must fire
      - { event: {...}, expect: false }   # a benign event that must not fire

so the rule set is self-verifying: `aidetect test` runs every embedded case.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import condition, matcher

REQUIRED = ["title", "id", "description", "logsource", "detection", "level", "tags"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
UNSUPPORTED_COND = re.compile(r"\|\s*count|aggregation|near\s", re.I)
DOMAINS = {"llm_app", "mcp", "agent", "ml_platform"}


@dataclass
class RuleError:
    path: str
    message: str


@dataclass
class ValidationReport:
    rules: list[dict[str, Any]] = field(default_factory=list)
    errors: list[RuleError] = field(default_factory=list)
    test_failures: list[RuleError] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors and not self.test_failures


def load_rule(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def validate_rule(rule: dict[str, Any], rel: str, known_ids: set[str]) -> list[RuleError]:
    errs: list[RuleError] = []

    def err(msg: str) -> None:
        errs.append(RuleError(rel, msg))

    if not isinstance(rule, dict):
        return [RuleError(rel, "rule is not a mapping")]
    for key in REQUIRED:
        if key not in rule:
            err(f"missing required field '{key}'")
    if errs:
        return errs

    if not UUID_RE.match(str(rule["id"])):
        err(f"id '{rule['id']}' is not a UUID")
    if rule["id"] in known_ids:
        err(f"duplicate rule id '{rule['id']}'")
    if rule["level"] not in LEVELS:
        err(f"level '{rule['level']}' not in {sorted(LEVELS)}")

    tags = [str(t) for t in (rule.get("tags") or [])]
    tag_prefixes = ("owasp-llm", "atlas.", "attack.")
    if not any(t.startswith(tag_prefixes) for t in tags):
        err("tags should include at least one owasp-llm / atlas. / attack. reference")

    ls = rule.get("logsource")
    if not isinstance(ls, dict) or not (ls.get("product") or ls.get("category") or ls.get("service")):
        err("logsource must set product, category or service")
    if isinstance(ls, dict) and ls.get("product") and ls["product"] not in DOMAINS:
        err(f"logsource.product '{ls.get('product')}' not in {sorted(DOMAINS)}")

    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        err("detection must be a mapping with a 'condition'")
        return errs
    cond = str(detection["condition"])
    if UNSUPPORTED_COND.search(cond):
        err("count/aggregation conditions are not supported by the single-event matcher")
    searches = [k for k in detection if k != "condition"]
    if not searches:
        err("detection has no search identifiers")
    try:
        condition.parse(cond, searches)
    except condition.ConditionError as exc:
        err(f"condition: {exc}")
    return errs


def run_rule_tests(rule: dict[str, Any], rel: str) -> list[RuleError]:
    failures: list[RuleError] = []
    tests = rule.get("tests")
    if not tests:
        failures.append(RuleError(rel, "rule has no embedded tests (need >=1 true and >=1 false)"))
        return failures
    saw_true = saw_false = False
    for i, case in enumerate(tests):
        expect = bool(case.get("expect"))
        saw_true |= expect
        saw_false |= not expect
        try:
            got = matcher.matches(rule, case.get("event", {}))
        except Exception as exc:  # noqa: BLE001
            failures.append(RuleError(rel, f"test[{i}] raised {type(exc).__name__}: {exc}"))
            continue
        if got != expect:
            failures.append(RuleError(rel, f"test[{i}] expected {expect}, got {got}"))
    if not (saw_true and saw_false):
        failures.append(RuleError(rel, "needs at least one expect:true and one expect:false test"))
    return failures


def validate_tree(root: Path, run_tests: bool = True) -> ValidationReport:
    report = ValidationReport()
    known_ids: set[str] = set()
    for path in sorted(root.rglob("*.yml")) + sorted(root.rglob("*.yaml")):
        rel = str(path.relative_to(root))
        try:
            rule = load_rule(path)
        except yaml.YAMLError as exc:
            report.errors.append(RuleError(rel, f"invalid YAML: {exc}"))
            continue
        errs = validate_rule(rule, rel, known_ids)
        report.errors.extend(errs)
        if not errs:
            known_ids.add(rule["id"])
            report.rules.append(rule)
            if run_tests:
                report.test_failures.extend(run_rule_tests(rule, rel))
    return report
