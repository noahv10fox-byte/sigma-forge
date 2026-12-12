"""Problems reported by the validator."""

from __future__ import annotations

from dataclasses import dataclass

ERROR = "error"
AVISO = "aviso"


@dataclass(frozen=True)
class Problem:
    """One validation finding: an error (rule is invalid) or a warning."""

    severity: str
    message: str

    def render(self) -> str:
        return f"  {self.severity}: {self.message}"


def error(message: str) -> Problem:
    return Problem(ERROR, message)


def aviso(message: str) -> Problem:
    return Problem(AVISO, message)


def has_errors(problems: list[Problem]) -> bool:
    return any(problem.severity == ERROR for problem in problems)
