"""Read a Sigma rule file from disk."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class RuleFileError(Exception):
    """The file is missing, unreadable or not valid YAML."""


def read_yaml(path: str) -> Any:
    """Return the YAML document of ``path``.

    Raises :class:`RuleFileError` with a message ready for the user.
    """
    file_path = Path(path)
    if file_path.is_dir():
        raise RuleFileError(f"`{path}` es un directorio, no un fichero")
    try:
        raw = file_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise RuleFileError(f"no encuentro el fichero `{path}`") from None
    except IsADirectoryError:
        raise RuleFileError(f"`{path}` es un directorio, no un fichero") from None
    except UnicodeDecodeError:
        raise RuleFileError(f"`{path}` no está codificado en UTF-8") from None
    except OSError as exc:
        raise RuleFileError(f"no puedo leer `{path}`: {exc.strerror or exc}") from None

    try:
        return yaml.safe_load(raw)
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark
        where = f" (línea {mark.line + 1})" if mark is not None else ""
        reason = exc.problem or "error de sintaxis"
        raise RuleFileError(f"YAML no válido en `{path}`{where}: {reason}") from None
    except yaml.YAMLError as exc:
        raise RuleFileError(f"YAML no válido en `{path}`: {exc}") from None
