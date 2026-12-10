"""Match a Sigma-subset rule against a single JSON log event."""

from __future__ import annotations

import re
from typing import Any

from . import condition

# Field modifiers we support on a `field|mod` key.
STRING_MODS = {"contains", "startswith", "endswith", "re", "cased"}
NUM_MODS = {"gt", "gte", "lt", "lte"}


def get_field(event: dict[str, Any], path: str) -> Any:
    """Dot-path lookup into nested JSON (``tool.arguments.url``)."""
    cur: Any = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else str(value)


def _match_scalar(actual: Any, expected: Any, mods: list[str]) -> bool:
    if actual is None:
        return False
    cased = "cased" in mods
    # Numeric comparisons
    for m in NUM_MODS:
        if m in mods:
            try:
                a, e = float(actual), float(expected)
            except (TypeError, ValueError):
                return False
            return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[m]
    if isinstance(actual, (list, tuple)):
        return any(_match_scalar(item, expected, mods) for item in actual)
    text = _as_text(actual)
    exp = _as_text(expected)
    if not cased:
        text, exp = text.lower(), exp.lower()
    if "re" in mods:
        flags = 0 if cased else re.IGNORECASE
        return re.search(_as_text(expected), _as_text(actual), flags) is not None
    if "contains" in mods:
        return exp in text
    if "startswith" in mods:
        return text.startswith(exp)
    if "endswith" in mods:
        return text.endswith(exp)
    return text == exp


def _match_field(event: dict[str, Any], key: str, expected: Any) -> bool:
    field, *mod_parts = key.split("|")
    mods = mod_parts
    actual = get_field(event, field)
    all_values = "all" in mods
    mods = [m for m in mods if m not in ("all",)]
    expected_list = expected if isinstance(expected, list) else [expected]
    if all_values:
        return all(_match_scalar(actual, e, mods) for e in expected_list)
    return any(_match_scalar(actual, e, mods) for e in expected_list)


def _match_search(event: dict[str, Any], search: Any) -> bool:
    if isinstance(search, list):
        # list of maps: OR across the entries (Sigma semantics)
        return any(_match_search(event, item) for item in search)
    if isinstance(search, dict):
        return all(_match_field(event, k, v) for k, v in search.items())
    # a bare keyword: search across all stringified top-level values
    needle = _as_text(search).lower()
    return needle in " ".join(_as_text(v) for v in event.values()).lower()


def matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    detection = rule["detection"]
    cond = detection["condition"]
    searches = {k: v for k, v in detection.items() if k != "condition"}
    results = {name: _match_search(event, body) for name, body in searches.items()}
    tree = condition.parse(cond, list(searches))
    return condition.evaluate(tree, results)
