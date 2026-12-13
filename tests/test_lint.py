"""`lint`: one summary per rule, a total, and the exit code that matches it."""

from __future__ import annotations

from pathlib import Path

import pytest

from sigma_forge import cli
from sigma_forge.cli import main
from sigma_forge.lint import collect, counts, find_rules

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "tests" / "rules"

EXACT_RULE = """title: Regla Exacta
id: 1b2c3d4e-5f60-4718-9a2b-3c4d5e6f7a01
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
"""

WARNING_RULE = """title: Regla Con Aviso
id: 2c3d4e5f-6071-4829-8b3c-4d5e6f7a8b02
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID|contains: 46
  condition: selection
"""

BROKEN_RULE = """title: Regla Sin Id
logsource:
  product: windows
detection:
  selection:
    EventID: 1
  condition: selection
"""


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def make_dir(tmp_path: Path, *bodies: str) -> Path:
    directory = tmp_path / "reglas"
    directory.mkdir()
    for index, body in enumerate(bodies):
        (directory / f"regla_{index}.yml").write_text(body, encoding="utf-8")
    return directory


def test_valid_directory_exits_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    directory = make_dir(tmp_path, EXACT_RULE)
    code, out, err = run(["lint", str(directory)], capsys)
    assert code == cli.EXIT_OK, err
    assert err == ""
    assert "válida: sí" in out
    assert "avisos:" in out
    # Suricata never produces an exact signature, so it always fails.
    assert "destinos que fallan: suricata" in out
    assert "Total: 1 regla, 1 válida, 0 no válidas, 1 con avisos" in out


def test_warning_rule_exits_zero_without_strict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = make_dir(tmp_path, WARNING_RULE)
    code, out, _ = run(["lint", str(directory)], capsys)
    assert code == cli.EXIT_OK
    assert "destinos que fallan: suricata, elastic" in out
    assert "Total: 1 regla, 1 válida, 0 no válidas, 1 con avisos" in out


def test_warning_rule_exits_one_with_strict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = make_dir(tmp_path, WARNING_RULE)
    code, _, err = run(["lint", str(directory), "--strict"], capsys)
    assert code == cli.EXIT_STRICT
    assert "modo estricto" in err


def test_invalid_rule_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    directory = make_dir(tmp_path, EXACT_RULE, BROKEN_RULE)
    code, out, _ = run(["lint", str(directory)], capsys)
    assert code == cli.EXIT_INVALID
    assert "válida: no" in out
    assert "destinos que fallan: todos (regla no válida)" in out
    assert "Total: 2 reglas, 1 válida, 1 no válida, 1 con avisos" in out


def test_invalid_rule_beats_strict(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    directory = make_dir(tmp_path, WARNING_RULE, BROKEN_RULE)
    code, _, _ = run(["lint", str(directory), "--strict"], capsys)
    assert code == cli.EXIT_INVALID


def test_unreadable_rule_counts_as_invalid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = make_dir(tmp_path)
    (directory / "vacia.yml").write_text("", encoding="utf-8")
    code, out, _ = run(["lint", str(directory)], capsys)
    assert code == cli.EXIT_INVALID
    assert "está vacío" in out


def test_every_rule_gets_a_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    directory = make_dir(tmp_path, EXACT_RULE, WARNING_RULE, BROKEN_RULE)
    (directory / "otra.yaml").write_text(EXACT_RULE, encoding="utf-8")
    code, out, _ = run(["lint", str(directory)], capsys)
    assert code == cli.EXIT_INVALID
    headers = [line for line in out.splitlines() if line.startswith("Regla: ")]
    assert len(headers) == 4
    assert headers == sorted(headers)


def test_missing_directory(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["lint", str(RULES / "no_existe")], capsys)
    assert code == cli.EXIT_INVALID
    assert out == ""
    assert "no encuentro el directorio" in err
    assert "Traceback" not in err


def test_file_instead_of_directory(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(["lint", str(RULES / "win_failed_logon.yml")], capsys)
    assert code == cli.EXIT_INVALID
    assert "es un fichero, no un directorio" in err


def test_directory_without_rules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "notas.txt").write_text("nada", encoding="utf-8")
    code, _, err = run(["lint", str(tmp_path)], capsys)
    assert code == cli.EXIT_INVALID
    assert "no encuentro reglas" in err


def test_lint_the_corpus(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["lint", str(RULES)], capsys)
    assert code == cli.EXIT_INVALID
    assert err == ""
    assert "Total: 23 reglas, 16 válidas, 7 no válidas" in out


def test_find_rules_and_counts_are_sorted(tmp_path: Path) -> None:
    directory = make_dir(tmp_path, EXACT_RULE, BROKEN_RULE)
    found = find_rules(directory)
    assert [path.name for path in found] == ["regla_0.yml", "regla_1.yml"]
    totals = counts(collect(directory))
    assert totals == {
        "total": 2,
        "validas": 1,
        "invalidas": 1,
        "con_avisos": 1,
    }
