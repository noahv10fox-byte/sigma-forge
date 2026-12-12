"""Problems reported by the validator."""

from __future__ import annotations

from dataclasses import dataclass

ERROR = "error"
AVISO = "aviso"


#: Code for warnings that the translator repeats with more detail, so `convert`
#: reports the omission once instead of twice.
NOT_TRANSLATABLE = "not_translatable"


@dataclass(frozen=True)
class Problem:
    """One validation finding: an error (rule is invalid) or a warning."""

    severity: str
    message: str
    code: str = ""

    def render(self) -> str:
        return f"  {self.severity}: {self.message}"


def error(message: str, code: str = "") -> Problem:
    return Problem(ERROR, message, code)


def aviso(message: str, code: str = "") -> Problem:
    return Problem(AVISO, message, code)


def has_errors(problems: list[Problem]) -> bool:
    return any(problem.severity == ERROR for problem in problems)
