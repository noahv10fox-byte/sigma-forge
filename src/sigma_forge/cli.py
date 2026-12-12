"""Command line interface for sigma-forge."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .load import RuleFileError, read_yaml
from .problems import NOT_TRANSLATABLE, Problem, has_errors
from .targets import TARGETS
from .translate import Conversion, convert
from .validate import validate_rule

EXIT_OK = 0
EXIT_STRICT = 1
EXIT_INVALID = 2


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
        "--target", required=True, choices=TARGETS, help="destino de la traducción"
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

    conversion = convert(doc, target)
    # The translator explains these omissions again, with the target details.
    warnings_from_validation = [
        problem.message
        for problem in problems
        if problem.severity == "aviso" and problem.code != NOT_TRANSLATABLE
    ]
    conversion.warnings[:0] = warnings_from_validation

    if strict and conversion.warnings:
        print("modo estricto: la traducción no es exacta", file=sys.stderr)
        for warning in conversion.warnings:
            print(f"  - {warning}", file=sys.stderr)
        return EXIT_STRICT

    print(_conversion_json(conversion) if output_format == "json" else _conversion_text(conversion))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    _utf8_streams()
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate":
            return _cmd_validate(args.rule)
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
