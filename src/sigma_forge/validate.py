"""Validate a Sigma rule before any translation happens."""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from itertools import product
from typing import Any

from .condition import And, ConditionError, Negate, Of, Or, Ref, parse_condition, references
from .problems import NOT_TRANSLATABLE, Problem, aviso, error, has_errors
from .tree import SUPPORTED_MODIFIERS

REQUIRED_FIELDS = ("title", "id", "logsource", "detection")
LOGSIGNATURE_KEYS = ("product", "category", "service")

#: Modifiers known by the Sigma specification. A rule may use them, but this
#: project does not translate all of them, and says so with a warning.
KNOWN_MODIFIERS = frozenset(
    {
        "all",
        "base64",
        "base64offset",
        "cidr",
        "contains",
        "endswith",
        "exists",
        "expand",
        "fieldref",
        "gt",
        "gte",
        "lt",
        "lte",
        "neq",
        "re",
        "startswith",
        "utf16",
        "utf16be",
        "utf16le",
        "wide",
        "windash",
    }
)

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def validate_rule(doc: Any) -> list[Problem]:
    """Return every problem found in the parsed YAML document ``doc``."""
    if not isinstance(doc, dict):
        return [error("la regla debe ser un mapa YAML con claves `title`, `detection`, ...")]

    problems: list[Problem] = []
    problems.extend(_check_headers(doc))

    logsource = doc.get("logsource")
    if isinstance(logsource, dict):
        problems.extend(_check_logsource(logsource))

    detection = doc.get("detection")
    if isinstance(detection, dict):
        problems.extend(_check_detection(detection))
    return problems


def is_valid(problems: list[Problem]) -> bool:
    return not has_errors(problems)


def _present(value: Any) -> bool:
    return value is not None and value != "" and value != {} and value != []


def _check_headers(doc: dict[str, Any]) -> list[Problem]:
    problems: list[Problem] = []

    title = doc.get("title")
    if not _present(title):
        problems.append(error("falta el campo obligatorio `title`"))
    elif not isinstance(title, str):
        problems.append(error("`title` debe ser texto"))

    rule_id = doc.get("id")
    if not _present(rule_id):
        problems.append(error("falta el campo obligatorio `id`"))
    elif not isinstance(rule_id, str):
        problems.append(error("`id` debe ser texto (un UUID)"))
    elif not _UUID.match(rule_id):
        problems.append(aviso(f"`id` no es un UUID: `{rule_id}`"))

    logsource = doc.get("logsource")
    if not _present(logsource):
        problems.append(error("falta el campo obligatorio `logsource`"))
    elif not isinstance(logsource, dict):
        problems.append(error("`logsource` debe ser un mapa con `product`, `category` o `service`"))

    detection = doc.get("detection")
    if not _present(detection):
        problems.append(error("falta el campo obligatorio `detection`"))
    elif not isinstance(detection, dict):
        problems.append(error("`detection` debe ser un mapa con `condition` y sus selecciones"))

    return problems


def _check_logsource(logsource: dict[Any, Any]) -> list[Problem]:
    if not any(_present(logsource.get(key)) for key in LOGSIGNATURE_KEYS):
        return [error("`logsource` necesita al menos uno de `product`, `category` o `service`")]
    problems: list[Problem] = []
    for key in LOGSIGNATURE_KEYS:
        value = logsource.get(key)
        if value is not None and not isinstance(value, str):
            problems.append(error(f"`logsource.{key}` debe ser texto"))
    return problems


def _check_detection(detection: dict[Any, Any]) -> list[Problem]:
    problems: list[Problem] = []
    names = [str(name) for name in detection if str(name) not in ("condition", "timeframe")]

    condition = detection.get("condition")
    if not _present(condition):
        problems.append(error("falta `detection.condition`"))
    elif not isinstance(condition, str):
        problems.append(error("`detection.condition` debe ser texto"))
    else:
        problems.extend(_check_condition(condition, names))

    if not names:
        problems.append(error("`detection` no define ninguna selección (por ejemplo `selection`)"))

    for name in names:
        problems.extend(_check_selection(name, detection[name]))

    return problems


def _check_condition(condition: str, names: list[str]) -> list[Problem]:
    problems: list[Problem] = []
    try:
        cond = parse_condition(condition)
    except ConditionError as exc:
        return [error(f"`condition` no es válida: {exc}")]

    before_refs = len(problems)
    for reference in references(cond):
        if reference == "them":
            if not names:
                problems.append(error("`condition` usa `them` pero no hay selecciones"))
            continue
        if "*" in reference or "?" in reference:
            if not any(_matches(name, reference) for name in names):
                problems.append(
                    error(f"`condition` usa `{reference}` y no coincide con ninguna selección")
                )
            continue
        if reference not in names:
            problems.append(
                error(f"`condition` hace referencia a una selección que no existe: `{reference}`")
            )

    if len(problems) == before_refs:
        constant = _constant_truth(cond, names)
        if constant is True:
            problems.append(
                error(
                    "`condition` es una tautología: coincide con cualquier evento",
                    code="CONDITION_TAUTOLOGY",
                )
            )
        elif constant is False:
            problems.append(
                error(
                    "`condition` es una contradicción: no coincide con ningún evento",
                    code="CONDITION_CONTRADICTION",
                )
            )
    return problems


def _constant_truth(cond: Any, names: list[str]) -> bool | None:
    variables = list(names)
    assignments = product((False, True), repeat=len(variables)) if variables else [()]
    results: set[bool] = set()
    for assignment in assignments:
        amap = dict(zip(variables, assignment, strict=False))
        try:
            value = _eval_cond(cond, amap, variables)
        except Exception:
            return None
        results.add(value)
        if len(results) > 1:
            return None
    if len(results) == 1:
        return next(iter(results))
    return None


def _eval_cond(cond: Any, amap: dict[str, bool], names: list[str]) -> bool:
    if isinstance(cond, Ref):
        name = cond.name
        if name == "them":
            return all(amap.get(n, False) for n in names) if names else True
        if "*" in name or "?" in name:
            matched = [n for n in names if fnmatchcase(n, name)]
            return any(amap.get(n, False) for n in matched)
        return bool(amap.get(name, False))
    if isinstance(cond, Negate):
        return not _eval_cond(cond.child, amap, names)
    if isinstance(cond, And):
        return _eval_cond(cond.left, amap, names) and _eval_cond(cond.right, amap, names)
    if isinstance(cond, Or):
        return _eval_cond(cond.left, amap, names) or _eval_cond(cond.right, amap, names)
    if isinstance(cond, Of):
        if cond.pattern == "them":
            matched = list(names)
        else:
            matched = [n for n in names if fnmatchcase(n, cond.pattern)]
        if not matched:
            return False
        values = [amap.get(n, False) for n in matched]
        return any(values) if cond.mode == "one" else all(values)
    return False


def _matches(name: str, pattern: str) -> bool:
    return fnmatchcase(name, pattern)


def _check_selection(name: str, value: Any) -> list[Problem]:
    if isinstance(value, dict):
        return _check_map(name, value)
    if isinstance(value, list):
        if not value:
            return [error(f"la selección `{name}` está vacía")]
        problems: list[Problem] = []
        nested_maps = [item for item in value if isinstance(item, dict)]
        for item in nested_maps:
            problems.extend(_check_map(name, item))
        for item in value:
            if isinstance(item, (dict, list)):
                continue
            if not _check_scalar(item):
                problems.append(error(f"la selección `{name}` tiene un valor de tipo no válido"))
        if not nested_maps:
            problems.append(_keyword_aviso(name))
        return problems
    if isinstance(value, (str, int, float, bool)):
        return [_keyword_aviso(name)]
    return [error(f"la selección `{name}` tiene un tipo no válido: {type(value).__name__}")]


def _check_map(name: str, mapping: dict[Any, Any]) -> list[Problem]:
    problems: list[Problem] = []
    for raw_field, raw_value in mapping.items():
        field = str(raw_field)
        base, *modifiers = field.split("|")
        if not base.strip():
            problems.append(error(f"la selección `{name}` tiene un campo sin nombre: `{field}`"))
        for modifier in modifiers:
            modifier = modifier.strip().lower()
            if modifier in KNOWN_MODIFIERS:
                if modifier not in SUPPORTED_MODIFIERS:
                    problems.append(
                        aviso(
                            f"la selección `{name}` usa `{base}|{modifier}`; "
                            "sigma-forge no traduce ese modificador",
                            code=NOT_TRANSLATABLE,
                        )
                    )
                continue
            problems.append(
                error(
                    f"operador no válido en la selección `{name}`: `{field}` "
                    "(válidos: contains, startswith, endswith, re, all)"
                )
            )

        values = raw_value if isinstance(raw_value, list) else [raw_value]
        if not values:
            problems.append(
                error(f"la cláusula `{field}` de la selección `{name}` no tiene valores")
            )
        for item in values:
            if not _check_scalar(item):
                problems.append(
                    error(
                        f"la cláusula `{field}` de la selección `{name}` tiene un tipo de valor "
                        f"no válido: {type(item).__name__}"
                    )
                )
    return problems


def _keyword_aviso(name: str) -> Problem:
    if name == "keywords":
        return aviso(
            "`keywords` es una búsqueda por palabra clave sin campo; se omite al traducir",
            code=NOT_TRANSLATABLE,
        )
    return aviso(f"la selección `{name}` no tiene campos (búsqueda por palabra clave)")


def _check_scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool)) and value is not None


__all__ = ["KNOWN_MODIFIERS", "REQUIRED_FIELDS", "is_valid", "validate_rule"]
