"""Orchestration: rule document -> conversion result."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .fields import unknown_fields
from .targets import RENDERERS, TARGETS
from .tree import build_tree

#: Targets whose query keeps the rule field names, so the field table applies.
#: Suricata renames every field to a buffer and already warns for each field
#: with no buffer, so the table adds nothing there.
FIELD_TABLE_TARGETS = ("wazuh", "elastic")

#: Value of `--target` that translates to every target.
ALL_TARGETS = "all"


@dataclass
class Conversion:
    """Everything the CLI needs to print a conversion."""

    title: str
    rule_id: str
    target: str
    query: str
    warnings: list[str] = field(default_factory=list)


def check_target(target: str) -> str:
    if target not in TARGETS:
        raise ValueError(f"objetivo no soportado: `{target}` (usa: {', '.join(TARGETS)})")
    return target


def convert(rule: dict[str, Any], target: str) -> Conversion:
    check_target(target)
    warnings: list[str] = []
    root = build_tree(rule, warnings)
    query = RENDERERS[target](root, rule, warnings)
    if target in FIELD_TABLE_TARGETS:
        for unknown in unknown_fields(root, target):
            warnings.append(
                f"el campo `{unknown}` no existe en la tabla de campos de `{target}` "
                f"(fieldmap.yml); revísalo antes de usar la consulta"
            )
    return Conversion(
        title=str(rule.get("title", "")),
        rule_id=str(rule.get("id", "")),
        target=target,
        query=query,
        warnings=warnings,
    )


def convert_all(rule: dict[str, Any]) -> list[Conversion]:
    """Translate the rule to every target, in the order of ``TARGETS``."""
    return [convert(rule, target) for target in TARGETS]


__all__ = ["ALL_TARGETS", "Conversion", "check_target", "convert", "convert_all"]
