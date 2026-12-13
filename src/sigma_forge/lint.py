"""Inspect a directory of rules, one summary per rule plus a total."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .load import RuleFileError, read_yaml
from .problems import AVISO, NOT_TRANSLATABLE, Problem, error, has_errors
from .targets import TARGETS
from .translate import convert
from .validate import validate_rule

RULE_SUFFIXES = (".yml", ".yaml")


@dataclass
class RuleReport:
    """What ``lint`` says about one rule file."""

    path: Path
    problems: list[Problem] = field(default_factory=list)
    avisos: list[str] = field(default_factory=list)
    destinos_que_fallan: list[str] = field(default_factory=list)
    destino_estado: dict[str, str] = field(default_factory=dict)

    @property
    def valida(self) -> bool:
        return not has_errors(self.problems)


def find_rules(directory: Path) -> list[Path]:
    """Return the rule files under ``directory``, sorted."""
    return sorted(
        path
        for path in directory.rglob("*")
        if path.is_file() and path.suffix.lower() in RULE_SUFFIXES
    )


def inspect_rule(path: Path) -> RuleReport:
    """Validate and translate one rule, collecting its warnings per target."""
    report = RuleReport(path=path)
    try:
        doc = read_yaml(str(path))
    except RuleFileError as exc:
        report.problems = [error(str(exc))]
        return report

    problems = validate_rule(doc)
    report.problems = problems
    if has_errors(problems):
        report.destino_estado = {target: "omitida" for target in TARGETS}
        return report

    # The translators repeat these omissions with the target details.
    report.avisos = [
        problem.message
        for problem in problems
        if problem.severity == AVISO and problem.code != NOT_TRANSLATABLE
    ]
    for target in TARGETS:
        conversion = convert(doc, target)
        if _omitida(conversion):
            report.destino_estado[target] = "omitida"
        elif conversion.warnings:
            report.destino_estado[target] = "con_avisos"
            report.destinos_que_fallan.append(target)
            report.avisos.extend(f"{target}: {w}" for w in conversion.warnings)
        else:
            report.destino_estado[target] = "exacta"
    return report


def collect(directory: Path) -> list[RuleReport]:
    """Inspect every rule under ``directory``."""
    return [inspect_rule(path) for path in find_rules(directory)]


def _omitida(conversion: Any) -> bool:
    return "match_all" in conversion.query or "sin condiciones traducibles" in conversion.query


def destination_counts(reports: list[RuleReport]) -> dict[str, dict[str, int]]:
    """Return per-target counts of exact, with-warning and omitted rules."""
    result: dict[str, dict[str, int]] = {
        target: {"exactas": 0, "con_avisos": 0, "omitidas": 0} for target in TARGETS
    }
    for report in reports:
        for target in TARGETS:
            state = report.destino_estado.get(target, "omitida")
            if state == "exacta":
                result[target]["exactas"] += 1
            elif state == "con_avisos":
                result[target]["con_avisos"] += 1
            else:
                result[target]["omitidas"] += 1
    return result


def counts(reports: list[RuleReport]) -> dict[str, int]:
    """Return ``total``, ``validas``, ``invalidas`` and ``con_avisos``.

    A valid rule with at least one warning on any target counts as ``con avisos``:
    Suricata warns on every rule, so this is the usual case for log rules.
    """
    invalidas = sum(1 for report in reports if not report.valida)
    con_avisos = sum(1 for report in reports if report.valida and report.avisos)
    return {
        "total": len(reports),
        "validas": len(reports) - invalidas,
        "invalidas": invalidas,
        "con_avisos": con_avisos,
    }


__all__ = ["RuleReport", "collect", "counts", "find_rules", "inspect_rule"]
