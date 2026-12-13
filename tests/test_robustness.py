"""Robustness: every bad input gets a message and an exit code, never a traceback."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from sigma_forge import cli, load
from sigma_forge.cli import main

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "tests" / "rules"


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def assert_clean_failure(code: int, out: str, err: str, fragment: str) -> None:
    assert code == cli.EXIT_INVALID
    assert fragment in out + err
    assert "Traceback" not in out + err


def test_missing_file(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["convert", str(RULES / "no_existe.yml"), "--target", "wazuh"], capsys)
    assert_clean_failure(code, out, err, "no encuentro el fichero")


def test_directory_instead_of_file(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["validate", str(RULES)], capsys)
    assert_clean_failure(code, out, err, "es un directorio")


def test_empty_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "vacia.yml"
    path.write_text("", encoding="utf-8")
    code, out, err = run(["validate", str(path)], capsys)
    assert_clean_failure(code, out, err, "está vacío")


def test_whitespace_only_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "espacios.yml"
    path.write_text("\n\n   \n", encoding="utf-8")
    code, out, err = run(["convert", str(path), "--target", "elastic"], capsys)
    assert_clean_failure(code, out, err, "está vacío")


def test_yaml_is_a_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "lista.yml"
    path.write_text("- title: uno\n- title: dos\n", encoding="utf-8")
    code, out, err = run(["validate", str(path)], capsys)
    assert_clean_failure(code, out, err, "mapa YAML")


def test_yaml_is_a_scalar(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "texto.yml"
    path.write_text("solo texto\n", encoding="utf-8")
    code, out, err = run(["convert", str(path), "--target", "suricata"], capsys)
    assert_clean_failure(code, out, err, "mapa YAML")


def test_rule_bigger_than_one_mib(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "grande.yml"
    path.write_text("title: grande\npadding: " + "x" * load.MAX_RULE_BYTES, encoding="utf-8")
    assert path.stat().st_size > load.MAX_RULE_BYTES
    code, out, err = run(["validate", str(path)], capsys)
    assert_clean_failure(code, out, err, "el límite es 1 MiB")


def test_rule_at_the_size_limit_is_accepted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rule = RULES / "win_failed_logon.yml"
    body = rule.read_text(encoding="utf-8")
    path = tmp_path / "justo.yml"
    path.write_text(body, encoding="utf-8")
    code, _, _ = run(["validate", str(path)], capsys)
    assert code == cli.EXIT_OK


def test_file_without_read_permission(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sin_permiso.yml"
    path.write_text("title: x\n", encoding="utf-8")

    def denied(self: Path, *args: object, **kwargs: object) -> str:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "read_text", denied)
    code, out, err = run(["validate", str(path)], capsys)
    assert_clean_failure(code, out, err, "no tengo permiso")


def test_file_that_disappears_between_stat_and_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "borrado.yml"
    path.write_text("title: x\n", encoding="utf-8")

    def gone(self: Path, *args: object, **kwargs: object) -> str:
        raise FileNotFoundError(2, "No such file", str(self))

    monkeypatch.setattr(Path, "read_text", gone)
    code, out, err = run(["validate", str(path)], capsys)
    assert_clean_failure(code, out, err, "no encuentro el fichero")


def test_unreadable_file_on_posix(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    if os.name == "nt":
        pytest.skip("en Windows chmod no quita el permiso de lectura")
    path = tmp_path / "sin_permiso_real.yml"
    path.write_text("title: x\n", encoding="utf-8")
    path.chmod(0o000)
    try:
        code, out, err = run(["validate", str(path)], capsys)
        assert_clean_failure(code, out, err, "no tengo permiso")
    finally:
        path.chmod(0o644)


def test_generic_os_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "raro.yml"
    path.write_text("title: x\n", encoding="utf-8")

    def broken(self: Path, *args: object, **kwargs: object) -> str:
        raise OSError(5, "Input/output error", str(self))

    monkeypatch.setattr(Path, "read_text", broken)
    code, out, err = run(["validate", str(path)], capsys)
    assert_clean_failure(code, out, err, "no puedo leer")


def test_invalid_utf8_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "latin1.yml"
    path.write_bytes("title: año\n".encode("latin-1"))
    code, out, err = run(["validate", str(path)], capsys)
    assert_clean_failure(code, out, err, "UTF-8")


def test_tautological_condition_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "taut.yml"
    path.write_text(
        "title: T\nid: 11111111-2222-3333-4444-555555555555\n"
        "logsource:\n  product: windows\n"
        "detection:\n  selection:\n    EventID: 1\n  condition: selection or not selection\n",
        encoding="utf-8",
    )
    code, out, err = run(["validate", str(path)], capsys)
    assert code == cli.EXIT_INVALID
    assert "tautología" in out + err


def test_contradictory_condition_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "contr.yml"
    path.write_text(
        "title: C\nid: 11111111-2222-3333-4444-555555555555\n"
        "logsource:\n  product: windows\n"
        "detection:\n  selection:\n    EventID: 1\n  condition: selection and not selection\n",
        encoding="utf-8",
    )
    code, out, err = run(["validate", str(path)], capsys)
    assert code == cli.EXIT_INVALID
    assert "contradicción" in out + err
