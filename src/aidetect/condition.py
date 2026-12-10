"""Parse and evaluate Sigma `condition` expressions (a practical subset).

Supported: search-identifier names, ``and`` / ``or`` / ``not``, parentheses, and the
aggregates ``all of them`` / ``1 of them`` / ``all of <prefix>*`` / ``1 of <prefix>*``.
Not supported (rejected by the validator): count/aggregation pipes (``| count() > N``),
which need stateful correlation rather than single-event matching.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

_TOKEN = re.compile(r"\s*(\(|\)|\ball\b|\b1\b|\bof\b|\bthem\b|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_*\-]+)")


class ConditionError(ValueError):
    pass


def tokenize(expr: str) -> list[str]:
    tokens, pos = [], 0
    while pos < len(expr):
        m = _TOKEN.match(expr, pos)
        if not m:
            raise ConditionError(f"cannot parse condition at: {expr[pos:]!r}")
        pos = m.end()
        tokens.append(m.group(1))
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], identifiers: list[str]):
        self.t = tokens
        self.i = 0
        self.identifiers = identifiers

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def eat(self, expected: str | None = None) -> str:
        if self.i >= len(self.t):
            raise ConditionError("unexpected end of condition")
        tok = self.t[self.i]
        if expected and tok != expected:
            raise ConditionError(f"expected {expected!r}, got {tok!r}")
        self.i += 1
        return tok

    def parse(self):
        node = self.parse_or()
        if self.i != len(self.t):
            raise ConditionError(f"trailing tokens: {self.t[self.i:]}")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() == "or":
            self.eat("or")
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() == "and":
            self.eat("and")
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek() == "not":
            self.eat("not")
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        tok = self.peek()
        if tok == "(":
            self.eat("(")
            node = self.parse_or()
            self.eat(")")
            return node
        if tok in ("all", "1"):
            return self.parse_aggregate()
        tok = self.eat()
        return ("id", self._resolve(tok))

    def parse_aggregate(self):
        quant = self.eat()  # all | 1
        self.eat("of")
        target = self.eat()  # them | prefix*
        if target == "them":
            names = list(self.identifiers)
        elif target.endswith("*"):
            prefix = target[:-1]
            names = [n for n in self.identifiers if n.startswith(prefix)]
        else:
            names = [self._resolve(target)]
        if not names:
            raise ConditionError(f"'{quant} of {target}' matched no search identifiers")
        op = "and" if quant == "all" else "or"
        node = ("id", names[0])
        for n in names[1:]:
            node = (op, node, ("id", n))
        return node

    def _resolve(self, name: str) -> str:
        if name not in self.identifiers:
            raise ConditionError(f"condition references undefined search identifier '{name}'")
        return name


def parse(expr: str, identifiers: list[str]):
    return _Parser(tokenize(expr), identifiers).parse()


def evaluate(node, matches: Mapping[str, bool]) -> bool:
    kind = node[0]
    if kind == "id":
        return bool(matches.get(node[1], False))
    if kind == "not":
        return not evaluate(node[1], matches)
    if kind == "and":
        return evaluate(node[1], matches) and evaluate(node[2], matches)
    if kind == "or":
        return evaluate(node[1], matches) or evaluate(node[2], matches)
    raise ConditionError(f"bad node {node!r}")
