"""End to end tests: exact output and exact exit codes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from sigma_forge import cli
from sigma_forge.cli import main

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "tests" / "rules"
TARGETS = ("wazuh", "suricata", "elastic")

VALID_RULES = sorted(p for p in RULES.glob("*.yml") if not p.name.startswith("neg_"))
NEGATIVE_RULES = sorted(RULES.glob("neg_*.yml"))


def run_cli(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def golden(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def golden_with_path(path: Path, rule: Path) -> str:
    """Negative goldens keep the rule path out, so they run on any machine."""
    return golden(path).replace("{regla}", str(rule))


def test_corpus_size() -> None:
    assert len(VALID_RULES) == 16
    assert len(NEGATIVE_RULES) >= 5


@pytest.mark.parametrize("rule", VALID_RULES, ids=lambda p: p.stem)
@pytest.mark.parametrize("target", TARGETS)
def test_convert_text_matches_golden(
    rule: Path, target: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run_cli(["convert", str(rule), "--target", target], capsys)
    assert code == cli.EXIT_OK, err
    assert err == ""
    assert out == golden(RULES / f"{rule.stem}.{target}.txt")


@pytest.mark.parametrize("rule", VALID_RULES, ids=lambda p: p.stem)
@pytest.mark.parametrize("target", TARGETS)
def test_convert_json_matches_golden(
    rule: Path, target: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run_cli(["convert", str(rule), "--target", target, "--format", "json"], capsys)
    assert code == cli.EXIT_OK, err
    assert err == ""
    assert out == golden(RULES / f"{rule.stem}.{target}.json")


@pytest.mark.parametrize("rule", VALID_RULES, ids=lambda p: p.stem)
def test_json_object_is_stable(rule: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run_cli(
        ["convert", str(rule), "--target", "elastic", "--format", "json"], capsys
    )
    assert code == cli.EXIT_OK
    payload: dict[str, Any] = json.loads(out)
    assert list(payload) == ["regla", "objetivo", "consulta", "avisos"]
    assert list(payload["regla"]) == ["titulo", "id"]
    assert payload["objetivo"] == "elastic"
    assert isinstance(payload["consulta"], str)
    assert isinstance(payload["avisos"], list)
    json.loads(payload["consulta"])


@pytest.mark.parametrize("rule", VALID_RULES, ids=lambda p: p.stem)
def test_validate_accepts_corpus(rule: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run_cli(["validate", str(rule)], capsys)
    assert code == cli.EXIT_OK, err
    assert out.startswith(f"Válida: {rule}")


@pytest.mark.parametrize("rule", NEGATIVE_RULES, ids=lambda p: p.stem)
def test_validate_rejects_negative_cases(rule: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run_cli(["validate", str(rule)], capsys)
    assert code == cli.EXIT_INVALID
    assert out + err == golden_with_path(RULES / f"{rule.stem}.txt", rule)


@pytest.mark.parametrize("rule", NEGATIVE_RULES, ids=lambda p: p.stem)
def test_convert_refuses_invalid_rule(rule: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run_cli(["convert", str(rule), "--target", "wazuh", "--strict"], capsys)
    assert code == cli.EXIT_INVALID
    assert "No válida:" in out or "error:" in err


def test_strict_passes_on_exact_rule(capsys: pytest.CaptureFixture[str]) -> None:
    rule = RULES / "win_failed_logon.yml"
    code, out, err = run_cli(["convert", str(rule), "--target", "wazuh", "--strict"], capsys)
    assert code == cli.EXIT_OK
    assert err == ""
    assert "avisos: ninguno" in out

    code, out, err = run_cli(["convert", str(rule), "--target", "elastic", "--strict"], capsys)
    assert code == cli.EXIT_OK
    assert err == ""
    assert out == golden(RULES / "win_failed_logon.elastic.txt")


def test_strict_fails_on_warning(capsys: pytest.CaptureFixture[str]) -> None:
    rule = RULES / "dns_suspicious_tld.yml"
    code, out, err = run_cli(["convert", str(rule), "--target", "wazuh", "--strict"], capsys)
    assert code == cli.EXIT_STRICT
    assert out == ""
    assert "modo estricto" in err
    assert "  - " in err


def test_strict_suricata_always_warns(capsys: pytest.CaptureFixture[str]) -> None:
    rule = RULES / "web_c2_gate.yml"
    code, _, err = run_cli(["convert", str(rule), "--target", "suricata", "--strict"], capsys)
    assert code == cli.EXIT_STRICT
    assert "Suricata inspecciona tráfico de red" in err


def test_missing_file(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run_cli(["validate", str(RULES / "does_not_exist.yml")], capsys)
    assert code == cli.EXIT_INVALID
    assert out == ""
    assert "no encuentro el fichero" in err
    assert "Traceback" not in err


def test_directory_instead_of_file(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run_cli(["validate", str(RULES)], capsys)
    assert code == cli.EXIT_INVALID
    assert "es un directorio" in err


def test_unknown_target_exits_two() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "sigma_forge", "convert", "x.yml", "--target", "splunk"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
    )
    assert result.returncode == 2
    assert "invalid choice" in result.stderr


def test_convert_requires_target() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "sigma_forge", "convert", "x.yml"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
    )
    assert result.returncode == 2


def test_version() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "sigma_forge", "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "sigma-forge 0.10.0"


def test_module_entry_point_matches_golden() -> None:
    rule = RULES / "win_psexec_service.yml"
    result = subprocess.run(
        [sys.executable, "-m", "sigma_forge", "convert", str(rule), "--target", "wazuh"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == golden(RULES / "win_psexec_service.wazuh.txt")


def test_internal_error_has_no_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(_rule: dict[str, Any], _target: str) -> Any:
        raise RuntimeError("fallo simulado")

    monkeypatch.setattr(cli, "convert", boom)
    code, out, err = run_cli(
        ["convert", str(RULES / "win_failed_logon.yml"), "--target", "wazuh"], capsys
    )
    assert code == cli.EXIT_STRICT
    assert out == ""
    assert "error interno: RuntimeError: fallo simulado" in err
    assert "Traceback" not in err


def test_value_error_is_reported(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(_doc: Any, _target: str) -> Any:
        raise ValueError("objetivo no soportado")

    monkeypatch.setattr(cli, "convert", boom)
    code, _, err = run_cli(
        ["convert", str(RULES / "win_failed_logon.yml"), "--target", "wazuh"], capsys
    )
    assert code == cli.EXIT_INVALID
    assert "objetivo no soportado" in err
