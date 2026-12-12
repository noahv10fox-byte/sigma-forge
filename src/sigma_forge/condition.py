"""Parser for the ``detection.condition`` expression of a Sigma rule.

The supported grammar is small and explicit::

    or   := and ("or" and)*
    and  := unary ("and" unary)*
    unary := "not" unary | "(" or ")" | "1 of" group | "all of" group | name

Anything outside this grammar raises :class:`ConditionError`, so the caller can
report it instead of silently guessing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


class ConditionError(Exception):
    """The condition expression is not valid."""


@dataclass(frozen=True)
class Ref:
    name: str


@dataclass(frozen=True)
class And:
    left: Cond
    right: Cond


@dataclass(frozen=True)
class Or:
    left: Cond
    right: Cond


@dataclass(frozen=True)
class Negate:
    child: Cond


@dataclass(frozen=True)
class Of:
    """``1 of <pattern>`` (mode ``one``) or ``all of <pattern>`` (mode ``all``)."""

    mode: str
    pattern: str


Cond = Ref | And | Or | Negate | Of

_TOKEN = re.compile(r"\(|\)|[^\s()]+")
_KEYWORDS = frozenset({"and", "or", "not", "of"})


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text)


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self._tokens = tokens
        self._pos = 0

    def parse(self) -> Cond:
        node = self._parse_or()
        if self._pos != len(self._tokens):
            raise ConditionError(f"token inesperado `{self._tokens[self._pos]}`")
        return node

    def _peek(self) -> str | None:
        if self._pos >= len(self._tokens):
            return None
        return self._tokens[self._pos].lower()

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise ConditionError("la condición termina antes de tiempo")
        self._pos += 1
        return self._tokens[self._pos - 1]

    def _parse_or(self) -> Cond:
        node = self._parse_and()
        while self._peek() == "or":
            self._take()
            node = Or(node, self._parse_and())
        return node

    def _parse_and(self) -> Cond:
        node = self._parse_unary()
        while self._peek() == "and":
            self._take()
            node = And(node, self._parse_unary())
        return node

    def _parse_unary(self) -> Cond:
        token = self._peek()
        if token == "not":
            self._take()
            return Negate(self._parse_unary())
        if token == "(":
            self._take()
            node = self._parse_or()
            if self._peek() != ")":
                raise ConditionError("falta un `)` en la condición")
            self._take()
            return node
        if token == "1":
            self._take()
            if self._peek() != "of":
                raise ConditionError("`1` solo se admite como `1 of ...`")
            self._take()
            return Of("one", self._group_name())
        if token == "all":
            self._take()
            if self._peek() != "of":
                raise ConditionError("`all` solo se admite como `all of ...`")
            self._take()
            return Of("all", self._group_name())
        if token is None or token in _KEYWORDS or token in ("(", ")"):
            raise ConditionError(f"esperaba un nombre de selección y encontré `{token}`")
        return Ref(self._take())

    def _group_name(self) -> str:
        token = self._peek()
        if token is None or token in _KEYWORDS or token in ("(", ")"):
            raise ConditionError("`of` necesita un nombre de selección o un patrón")
        return self._take()


def parse_condition(text: str) -> Cond:
    """Parse a condition string. Raises :class:`ConditionError`."""
    tokens = tokenize(text)
    if not tokens:
        raise ConditionError("la condición está vacía")
    return _Parser(tokens).parse()


def references(cond: Cond) -> list[str]:
    """Return every selection name referenced by ``cond``, in order."""
    names: list[str] = []
    _collect(cond, names)
    return names


def _collect(cond: Cond, names: list[str]) -> None:
    if isinstance(cond, Ref):
        names.append(cond.name)
    elif isinstance(cond, Of):
        names.append(cond.pattern)
    elif isinstance(cond, Negate):
        _collect(cond.child, names)
    else:
        _collect(cond.left, names)
        _collect(cond.right, names)
