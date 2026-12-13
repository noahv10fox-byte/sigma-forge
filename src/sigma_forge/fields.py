"""Known fields per target, read from ``fieldmap.yml``.

A translation can be correct and still use a field that does not exist in the
destination. The table names the fields each target understands, so ``convert``
can warn with the field name and the target instead of writing a query that
never matches.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .tree import Clause, Node, Not

FIELDMAP_NAME = "fieldmap.yml"

#: The table that ships with the package.
FIELDMAP_PATH = Path(__file__).with_name(FIELDMAP_NAME)


class FieldMapError(Exception):
    """The field table is missing, unreadable or not a map of fields."""


@dataclass(frozen=True)
class FieldMap:
    """Field names accepted by each target, in lower case."""

    known: dict[str, frozenset[str]]

    def exists(self, field: str, target: str) -> bool:
        return field.strip().lower() in self.known.get(target, frozenset())


def _parse(raw: Any, path: Path) -> FieldMap:
    if not isinstance(raw, dict):
        raise FieldMapError(f"la tabla de campos `{path}` debe ser un mapa con la clave `campos`")
    campos = raw.get("campos")
    if not isinstance(campos, dict):
        raise FieldMapError(f"la tabla de campos `{path}` necesita la clave `campos`")
    known: dict[str, set[str]] = {}
    for canonical, entry in campos.items():
        if not isinstance(entry, dict):
            raise FieldMapError(
                f"la entrada `{canonical}` de la tabla de campos debe ser un mapa por destino"
            )
        for target, value in entry.items():
            if value is None or value == "":
                continue
            names = known.setdefault(str(target), set())
            names.add(str(canonical).strip().lower())
            names.add(str(value).strip().lower())
    return FieldMap({target: frozenset(names) for target, names in known.items()})


def load_fieldmap(path: Path | str | None = None) -> FieldMap:
    """Return the table in ``path``, or the table that ships with the package."""
    file_path = FIELDMAP_PATH if path is None else Path(path)
    try:
        raw: Any = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FieldMapError(f"no encuentro la tabla de campos `{file_path}`") from None
    except OSError as exc:
        raise FieldMapError(
            f"no puedo leer la tabla de campos `{file_path}`: {exc.strerror or exc}"
        ) from None
    except yaml.YAMLError as exc:
        raise FieldMapError(f"la tabla de campos `{file_path}` no es YAML válido: {exc}") from None
    return _parse(raw, file_path)


@lru_cache(maxsize=1)
def default_fieldmap() -> FieldMap:
    """Return the packaged table, parsed once per process."""
    return load_fieldmap()


def rule_fields(root: Node | None) -> list[str]:
    """Return the fields of the tree, in the order they appear, without repeats."""
    fields: list[str] = []

    def walk(node: Node) -> None:
        if isinstance(node, Clause):
            if node.field not in fields:
                fields.append(node.field)
            return
        if isinstance(node, Not):
            walk(node.child)
            return
        for option in node.options:
            walk(option)

    if root is not None:
        walk(root)
    return fields


def unknown_fields(root: Node | None, target: str, table: FieldMap | None = None) -> list[str]:
    """Return the fields of the tree that ``target`` does not know."""
    lookup = default_fieldmap() if table is None else table
    return [field for field in rule_fields(root) if not lookup.exists(field, target)]


__all__ = [
    "FIELDMAP_NAME",
    "FIELDMAP_PATH",
    "FieldMap",
    "FieldMapError",
    "default_fieldmap",
    "load_fieldmap",
    "rule_fields",
    "unknown_fields",
]
