"""Orchestration: rule document -> conversion result."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .targets import RENDERERS, TARGETS
from .tree import build_tree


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
    return Conversion(
        title=str(rule.get("title", "")),
        rule_id=str(rule.get("id", "")),
        target=target,
        query=query,
        warnings=warnings,
    )
