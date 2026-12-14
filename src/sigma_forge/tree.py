"""Build a small boolean tree from ``detection``.

The tree keeps the meaning of the rule. Each target translator walks it and
reports what it cannot express, instead of dropping it without a word.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from .condition import And, Cond, ConditionError, Negate, Of, Ref, parse_condition

#: Modifiers this project translates. Everything else is reported as a warning.
SUPPORTED_MODIFIERS = frozenset(
    {
        "contains",
        "startswith",
        "endswith",
        "re",
        "all",
        "exists",
        "cidr",
        "gt",
        "gte",
        "lt",
        "lte",
        "neq",
    }
)

#: Modifiers that Sigma allows and this project names on purpose when it skips them.
UNSUPPORTED_MODIFIERS = frozenset(
    {
        "base64",
        "base64offset",
        "cidr",
        "exists",
        "expand",
        "fieldref",
        "gt",
        "gte",
        "lt",
        "lte",
        "utf16",
        "utf16be",
        "utf16le",
        "wide",
        "windash",
    }
)

Scalar = str | int | float | bool


@dataclass(frozen=True)
class Clause:
    """One ``field``/``operator``/``value`` test."""

    field: str
    op: str
    value: Scalar


@dataclass(frozen=True)
class AllOf:
    options: tuple[Node, ...]


@dataclass(frozen=True)
class AnyOf:
    options: tuple[Node, ...]


@dataclass(frozen=True)
class Not:
    child: Node


Node = Clause | AllOf | AnyOf | Not


def build_tree(rule: dict[str, Any], warn: list[str]) -> Node | None:
    """Return the tree of the rule, appending warnings to ``warn``.

    ``None`` means that no part of the detection could be translated.
    """
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        return None

    selections: dict[str, Node | None] = {}
    for name, value in detection.items():
        if name in ("condition", "timeframe"):
            continue
        selections[name] = _build_selection(str(name), value, warn)

    condition = detection.get("condition")
    if not isinstance(condition, str):
        return None
    try:
        cond = parse_condition(condition)
    except ConditionError as exc:
        warn.append(f"no puedo interpretar la condición `{condition}`: {exc}")
        return None
    return _resolve(cond, selections, warn)


def _resolve(cond: Cond, selections: dict[str, Node | None], warn: list[str]) -> Node | None:
    if isinstance(cond, Ref):
        if cond.name == "them":
            return _all(list(selections.values()))
        return selections.get(cond.name)
    if isinstance(cond, Negate):
        child = _resolve(cond.child, selections, warn)
        return None if child is None else Not(child)
    if isinstance(cond, Of):
        names = _expand(cond.pattern, selections)
        if not names:
            warn.append(f"`{cond.mode} of {cond.pattern}` no coincide con ninguna selección")
            return None
        nodes: list[Node] = []
        for name in names:
            node = selections.get(name)
            if node is None:
                warn.append(f"la selección `{name}` no se pudo traducir y se omite")
                continue
            nodes.append(node)
        return _all(nodes) if cond.mode == "all" else _any(nodes)

    kids: list[Node] = []
    for part in (cond.left, cond.right):
        resolved = _resolve(part, selections, warn)
        if resolved is None:
            warn.append("una parte de la condición se omite porque no se pudo traducir")
            continue
        kids.append(resolved)
    return _all(kids) if isinstance(cond, And) else _any(kids)


def _all(nodes: Iterable[Node | None]) -> Node | None:
    present = [node for node in nodes if node is not None]
    if not present:
        return None
    if len(present) == 1:
        return present[0]
    return AllOf(tuple(present))


def _any(nodes: Iterable[Node | None]) -> Node | None:
    present = [node for node in nodes if node is not None]
    if not present:
        return None
    if len(present) == 1:
        return present[0]
    return AnyOf(tuple(present))


def _expand(pattern: str, selections: dict[str, Node | None]) -> list[str]:
    if pattern == "them":
        return list(selections)
    return [name for name in selections if fnmatchcase(name, pattern)]


def _build_selection(name: str, value: Any, warn: list[str]) -> Node | None:
    if isinstance(value, dict):
        return _build_map(name, value, warn)
    if isinstance(value, list):
        if not value:
            warn.append(f"la selección `{name}` está vacía y se omite")
            return None
        if any(not isinstance(item, dict) for item in value):
            _build_keyword(name, warn)
        nodes: list[Node] = []
        for item in value:
            if not isinstance(item, dict):
                continue
            node = _build_map(name, item, warn)
            if node is not None:
                nodes.append(node)
        return _any(nodes)
    _build_keyword(name, warn)
    return None


def _build_keyword(name: str, warn: list[str]) -> None:
    if name == "keywords":
        warn.append(
            "`detection.keywords` busca texto sin campo; ningún objetivo lo expresa igual, "
            "así que se omite y hay que añadirlo a mano"
        )
        return
    warn.append(
        f"la selección `{name}` busca una palabra clave sin campo; "
        "no la traduzco porque no hay campo al que aplicarla"
    )


def _build_map(name: str, mapping: dict[Any, Any], warn: list[str]) -> Node | None:
    nodes: list[Node] = []
    for raw_field, raw_value in mapping.items():
        field_key = str(raw_field)
        parts = field_key.split("|")
        modifiers = [part.strip().lower() for part in parts[1:] if part.strip()]
        if "neq" in modifiers:
            base_parts = [parts[0]] + [part for part in parts[1:] if part.strip().lower() != "neq"]
            base_key = "|".join(base_parts)
            node = _build_field(name, base_key, raw_value, warn)
            if node is not None:
                node = Not(node)
        else:
            node = _build_field(name, field_key, raw_value, warn)
        if node is not None:
            nodes.append(node)
    return _all(nodes)


def _build_field(name: str, field_key: str, value: Any, warn: list[str]) -> Node | None:
    parts = field_key.split("|")
    field = parts[0].strip()
    modifiers = [part.strip().lower() for part in parts[1:] if part.strip()]
    if not field:
        warn.append(f"la selección `{name}` tiene un campo sin nombre (`{field_key}`); se omite")
        return None
    unknown = sorted({modifier for modifier in modifiers if modifier not in SUPPORTED_MODIFIERS})
    if unknown:
        listed = "|".join(unknown)
        hint = (
            " (`base64` obligaría a codificar el valor en cada destino)"
            if any(modifier.startswith("base64") for modifier in unknown)
            else ""
        )
        warn.append(
            f"la selección `{name}` usa modificadores que no traduzco (`{listed}`){hint}; "
            f"la cláusula `{field}` se omite"
        )
        return None

    operators = [modifier for modifier in modifiers if modifier != "all"]
    if "exists" in operators:
        if any(modifier != "exists" for modifier in operators):
            listed = "|".join(operators)
            warn.append(
                f"la selección `{name}` combina varios operadores en `{field}` (`{listed}`); "
                "no la traduzco porque el orden cambia el resultado"
            )
            return None
        op = "exists"
        items = value if isinstance(value, list) else [value]
        clauses = tuple(Clause(field, op, item) for item in items if isinstance(item, bool))
        if not clauses:
            warn.append(
                f"la cláusula `{field}` de la selección `{name}` no tiene valores; se omite"
            )
            return None
        if "all" in modifiers:
            return clauses[0] if len(clauses) == 1 else AllOf(clauses)
        return clauses[0] if len(clauses) == 1 else AnyOf(clauses)

    if "cidr" in operators:
        if any(modifier != "cidr" for modifier in operators):
            listed = "|".join(operators)
            warn.append(
                f"la selección `{name}` combina varios operadores en `{field}` (`{listed}`); "
                "no la traduzco porque el orden cambia el resultado"
            )
            return None
        op = "cidr"
        items = value if isinstance(value, list) else [value]
        clauses = tuple(Clause(field, op, item) for item in items if isinstance(item, str))
        if not clauses:
            warn.append(
                f"la cláusula `{field}` de la selección `{name}` no tiene valores; se omite"
            )
            return None
        if "all" in modifiers:
            return clauses[0] if len(clauses) == 1 else AllOf(clauses)
        return clauses[0] if len(clauses) == 1 else AnyOf(clauses)

    if len(set(operators)) > 1:
        listed = "|".join(operators)
        warn.append(
            f"la selección `{name}` combina varios operadores en `{field}` (`{listed}`); "
            "no la traduzco porque el orden cambia el resultado"
        )
        return None

    op = operators[0] if operators else "eq"
    items = value if isinstance(value, list) else [value]
    clauses = tuple(Clause(field, op, item) for item in items if _is_scalar(item))
    if not clauses:
        warn.append(f"la cláusula `{field}` de la selección `{name}` no tiene valores; se omite")
        return None
    if "all" in modifiers:
        return clauses[0] if len(clauses) == 1 else AllOf(clauses)
    return clauses[0] if len(clauses) == 1 else AnyOf(clauses)


def _is_scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool))


def conjuncts(node: Node | None) -> list[Node]:
    """Split the top of the tree into the parts joined with AND."""
    if node is None:
        return []
    if isinstance(node, AllOf):
        parts: list[Node] = []
        for option in node.options:
            parts.extend(conjuncts(option))
        return parts
    return [node]
