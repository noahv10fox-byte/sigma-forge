"""Command line interface for sigma-forge."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .lint import RuleReport, collect, counts, destination_counts, find_rules
from .load import RuleFileError, read_yaml
from .problems import NOT_TRANSLATABLE, Problem, has_errors
from .targets import TARGETS
from .translate import ALL_TARGETS, Conversion, convert, convert_all
from .tree import Clause, Not, build_tree
from .validate import validate_rule

EXIT_OK = 0
EXIT_STRICT = 1
EXIT_INVALID = 2

TARGET_CHOICES: tuple[str, ...] = (*TARGETS, ALL_TARGETS)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma-forge",
        description="Traduce reglas Sigma a Wazuh, Suricata y Elastic.",
    )
    parser.add_argument("--version", action="version", version=f"sigma-forge {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    convert_parser = subparsers.add_parser("convert", help="traduce una regla a un objetivo")
    convert_parser.add_argument("rule", help="fichero YAML de la regla")
    convert_parser.add_argument(
        "--target",
        required=True,
        choices=TARGET_CHOICES,
        help="destino de la traducción (`all` traduce a los tres)",
    )
    convert_parser.add_argument(
        "--format", default="text", choices=("text", "json"), help="formato de salida"
    )
    convert_parser.add_argument(
        "--strict",
        action="store_true",
        help="termina con código 1 si algún aviso impide una traducción exacta",
    )

    validate_parser = subparsers.add_parser("validate", help="valida una regla")
    validate_parser.add_argument("rule", help="fichero YAML de la regla")

    explain_parser = subparsers.add_parser(
        "explain", help="explica cláusula por cláusula una regla traducida"
    )
    explain_parser.add_argument("rule", help="fichero YAML de la regla")
    explain_parser.add_argument(
        "--target",
        required=True,
        choices=TARGETS,
        help="destino de la traducción",
    )
    explain_parser.add_argument(
        "--format", default="text", choices=("text", "json"), help="formato de salida"
    )

    lint_parser = subparsers.add_parser("lint", help="resume un directorio de reglas")
    lint_parser.add_argument("directory", help="directorio con ficheros .yml o .yaml")
    lint_parser.add_argument(
        "--strict",
        action="store_true",
        help="termina con código 1 si todas las reglas son válidas pero hay avisos",
    )
    return parser


def _utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if encoding in ("utf8", ""):
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            continue


def _problems_block(problems: list[Problem]) -> str:
    return "\n".join(problem.render() for problem in problems)


def _conversion_text(conversion: Conversion) -> str:
    lines = [
        f"regla: {conversion.title} ({conversion.rule_id})",
        f"objetivo: {conversion.target}",
        "consulta:",
        conversion.query,
        "",
    ]
    if conversion.warnings:
        lines.append("avisos:")
        lines.extend(f"  - {warning}" for warning in conversion.warnings)
    else:
        lines.append("avisos: ninguno")
    return "\n".join(lines)


def _conversion_json(conversion: Conversion) -> str:
    payload: dict[str, Any] = {
        "regla": {"titulo": conversion.title, "id": conversion.rule_id},
        "objetivo": conversion.target,
        "consulta": conversion.query,
        "avisos": conversion.warnings,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _section_lines(conversion: Conversion) -> list[str]:
    lines = [f"=== {conversion.target} ===", "consulta:", conversion.query, ""]
    if conversion.warnings:
        lines.append("avisos:")
        lines.extend(f"  - {warning}" for warning in conversion.warnings)
    else:
        lines.append("avisos: ninguno")
    return lines


def _all_text(conversions: list[Conversion]) -> str:
    first = conversions[0]
    lines = [
        f"regla: {first.title} ({first.rule_id})",
        "objetivos: " + ", ".join(conversion.target for conversion in conversions),
        "",
    ]
    for conversion in conversions:
        lines.extend(_section_lines(conversion))
        lines.append("")
    return "\n".join(lines[:-1])


def _all_json(conversions: list[Conversion]) -> str:
    first = conversions[0]
    payload: dict[str, Any] = {"regla": {"titulo": first.title, "id": first.rule_id}}
    for conversion in conversions:
        payload[conversion.target] = {
            "objetivo": conversion.target,
            "consulta": conversion.query,
            "avisos": conversion.warnings,
        }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _read_rule(path: str) -> tuple[Any, list[Problem]]:
    doc = read_yaml(path)
    return doc, validate_rule(doc)


def _cmd_validate(path: str) -> int:
    _, problems = _read_rule(path)
    if has_errors(problems):
        print(f"No válida: {path}")
        print(_problems_block(problems))
        return EXIT_INVALID
    print(f"Válida: {path}")
    if problems:
        print(_problems_block(problems))
    return EXIT_OK


def _cmd_convert(path: str, target: str, output_format: str, strict: bool) -> int:
    doc, problems = _read_rule(path)
    if has_errors(problems):
        print(f"No válida: {path}")
        print(_problems_block(problems))
        return EXIT_INVALID

    conversions = convert_all(doc) if target == ALL_TARGETS else [convert(doc, target)]
    # The translator explains these omissions again, with the target details.
    warnings_from_validation = [
        problem.message
        for problem in problems
        if problem.severity == "aviso" and problem.code != NOT_TRANSLATABLE
    ]
    for conversion in conversions:
        conversion.warnings[:0] = warnings_from_validation

    if strict and any(conversion.warnings for conversion in conversions):
        print("modo estricto: la traducción no es exacta", file=sys.stderr)
        if len(conversions) == 1:
            for warning in conversions[0].warnings:
                print(f"  - {warning}", file=sys.stderr)
        else:
            for conversion in conversions:
                for warning in conversion.warnings:
                    print(f"  [{conversion.target}] - {warning}", file=sys.stderr)
        return EXIT_STRICT

    if target == ALL_TARGETS:
        print(_all_json(conversions) if output_format == "json" else _all_text(conversions))
    else:
        conversion = conversions[0]
        print(
            _conversion_json(conversion)
            if output_format == "json"
            else _conversion_text(conversion)
        )
    return EXIT_OK


def _plural(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _collect_clauses(node: Any) -> list[Clause]:
    if node is None:
        return []
    if isinstance(node, Clause):
        return [node]
    if isinstance(node, Not):
        return _collect_clauses(node.child)
    clauses: list[Clause] = []
    for option in getattr(node, "options", ()):
        clauses.extend(_collect_clauses(option))
    return clauses


def _exacta(target: str, clause: Clause) -> bool:
    return clause.op == "eq"


def _cmd_explain(path: str, target: str, output_format: str) -> int:
    doc, problems = _read_rule(path)
    if has_errors(problems):
        print(f"No válida: {path}")
        print(_problems_block(problems))
        return EXIT_INVALID

    warnings: list[str] = []
    root = build_tree(doc, warnings)
    clauses = _collect_clauses(root)
    title = str(doc.get("title", ""))
    rule_id = str(doc.get("id", ""))

    items = [
        {
            "campo": clause.field,
            "operador": clause.op,
            "valor": clause.value,
            "exacta": _exacta(target, clause),
        }
        for clause in clauses
    ]

    if output_format == "json":
        payload = {
            "regla": {"titulo": title, "id": rule_id},
            "objetivo": target,
            "clausulas": items,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return EXIT_OK

    lines = [f"regla: {title} ({rule_id})", f"objetivo: {target}", "cláusulas:"]
    if not items:
        lines.append("  (ninguna)")
    else:
        for index, item in enumerate(items, start=1):
            exacta = "exacta" if item["exacta"] else "aproximada"
            lines.append(
                f"  {index}. campo: {item['campo']}, operador: {item['operador']}, "
                f"valor: {item['valor']}, {exacta}"
            )
    print("\n".join(lines))
    return EXIT_OK


def _report_lines(report: RuleReport) -> list[str]:
    lines = [f"Regla: {report.path}"]
    if not report.valida:
        lines.append("  válida: no")
        lines.append("  problemas:")
        lines.extend(f"    - {problem.severity}: {problem.message}" for problem in report.problems)
        lines.append("  destinos que fallan: todos (regla no válida)")
        return lines
    lines.append("  válida: sí")
    if report.avisos:
        lines.append("  avisos:")
        lines.extend(f"    - {aviso}" for aviso in report.avisos)
    else:
        lines.append("  avisos: ninguno")
    destinos = ", ".join(report.destinos_que_fallan) or "ninguno"
    lines.append(f"  destinos que fallan: {destinos}")
    return lines


def _lint_text(reports: list[RuleReport]) -> str:
    lines: list[str] = []
    for report in reports:
        lines.extend(_report_lines(report))
        lines.append("")
    totals = counts(reports)
    lines.append(
        f"Total: {_plural(totals['total'], 'regla', 'reglas')}, "
        f"{_plural(totals['validas'], 'válida', 'válidas')}, "
        f"{_plural(totals['invalidas'], 'no válida', 'no válidas')}, "
        f"{_plural(totals['con_avisos'], 'con avisos', 'con avisos')}"
    )
    lines.append("Por destino:")
    for target, counts_by_state in destination_counts(reports).items():
        lines.append(
            f"  {target}: {counts_by_state['exactas']} exactas, "
            f"{counts_by_state['con_avisos']} con avisos, "
            f"{counts_by_state['omitidas']} omitidas"
        )
    return "\n".join(lines)


def _cmd_lint(directory: str, strict: bool) -> int:
    path = Path(directory)
    if not path.exists():
        print(f"error: no encuentro el directorio `{directory}`", file=sys.stderr)
        return EXIT_INVALID
    if not path.is_dir():
        print(f"error: `{directory}` es un fichero, no un directorio", file=sys.stderr)
        return EXIT_INVALID
    if not find_rules(path):
        print(f"error: no encuentro reglas .yml ni .yaml en `{directory}`", file=sys.stderr)
        return EXIT_INVALID

    reports = collect(path)
    print(_lint_text(reports))
    totals = counts(reports)
    if totals["invalidas"]:
        return EXIT_INVALID
    if strict and totals["con_avisos"]:
        print(
            f"modo estricto: {_plural(len(reports), 'regla tiene', 'reglas tienen')} avisos",
            file=sys.stderr,
        )
        return EXIT_STRICT
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    _utf8_streams()
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate":
            return _cmd_validate(args.rule)
        if args.command == "explain":
            return _cmd_explain(args.rule, args.target, args.format)
        if args.command == "lint":
            return _cmd_lint(args.directory, args.strict)
        return _cmd_convert(args.rule, args.target, args.format, args.strict)
    except RuleFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INVALID
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INVALID
    except KeyboardInterrupt:
        print("error: interrumpido", file=sys.stderr)
        return 130
    except Exception as exc:  # no traceback ever reaches the user
        print(f"error interno: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_STRICT


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
