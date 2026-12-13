"""Field table: a field that does not exist in the target gets its own warning."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sigma_forge import cli
from sigma_forge.cli import main
from sigma_forge.fields import (
    FIELDMAP_PATH,
    FieldMap,
    FieldMapError,
    default_fieldmap,
    load_fieldmap,
    rule_fields,
    unknown_fields,
)
from sigma_forge.translate import convert
from sigma_forge.tree import Clause, Not

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "tests" / "rules"


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def rule_body(selection: str) -> str:
    return (
        "title: Regla Con Campo Raro\n"
        "id: 0b7c9d21-3e58-4a76-9f12-8c4d5e6f7a30\n"
        "logsource:\n"
        "  product: windows\n"
        "  service: sysmon\n"
        "detection:\n"
        "  selection:\n"
        f"{selection}"
        "  condition: selection\n"
    )


def write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "regla.yml"
    path.write_text(body, encoding="utf-8")
    return path


def test_packaged_table_has_the_documented_fields() -> None:
    table = default_fieldmap()
    assert table.exists("EventID", "wazuh")
    assert table.exists("Image", "wazuh")
    assert table.exists("http.host", "suricata")
    assert table.exists("process.executable", "elastic")
    assert not table.exists("EventID", "suricata")
    assert not table.exists("fuzzy_field", "wazuh")


def test_unknown_field_warns_with_field_and_target(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, rule_body("    EventID: 1\n    fuzzy_field: x\n"))
    code, out, err = run(["convert", str(path), "--target", "wazuh"], capsys)
    assert code == cli.EXIT_OK, err
    assert "el campo `fuzzy_field` no existe en la tabla de campos de `wazuh`" in out
    assert "el campo `EventID` no existe" not in out


def test_unknown_field_fails_in_strict_mode(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, rule_body("    fuzzy_field: x\n"))
    code, out, err = run(["convert", str(path), "--target", "elastic", "--strict"], capsys)
    assert code == cli.EXIT_STRICT
    assert out == ""
    assert "el campo `fuzzy_field` no existe en la tabla de campos de `elastic`" in err


def test_json_reports_the_field_warning(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, rule_body("    fuzzy_field: x\n"))
    code, out, _ = run(["convert", str(path), "--target", "wazuh", "--format", "json"], capsys)
    assert code == cli.EXIT_OK
    payload: dict[str, Any] = json.loads(out)
    assert any("fuzzy_field" in aviso and "wazuh" in aviso for aviso in payload["avisos"])


def test_target_name_is_also_accepted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, rule_body("    process.executable|endswith: cmd.exe\n"))
    code, out, err = run(["convert", str(path), "--target", "elastic"], capsys)
    assert code == cli.EXIT_OK, err
    assert "no existe en la tabla de campos" not in out

    code, out, err = run(["convert", str(path), "--target", "wazuh"], capsys)
    assert code == cli.EXIT_OK, err
    assert "el campo `process.executable` no existe en la tabla de campos de `wazuh`" in out


def test_suricata_keeps_its_own_field_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, rule_body("    fuzzy_field: x\n"))
    code, out, _ = run(["convert", str(path), "--target", "suricata"], capsys)
    assert code == cli.EXIT_OK
    assert "no existe en la tabla de campos" not in out
    assert "no tiene equivalente en Suricata" in out


def test_corpus_rules_do_not_get_field_warnings(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for rule in sorted(RULES.glob("*.yml")):
        if rule.name.startswith("neg_"):
            continue
        for target in ("wazuh", "elastic"):
            code, out, _ = run(
                ["convert", str(rule), "--target", target, "--format", "json"], capsys
            )
            assert code == cli.EXIT_OK
            payload: dict[str, Any] = json.loads(out)
            assert not [a for a in payload["avisos"] if "tabla de campos" in a], rule.name


def test_rule_fields_walks_the_tree() -> None:
    tree = Not(Clause("EventID", "eq", 1))
    assert rule_fields(tree) == ["EventID"]
    assert rule_fields(None) == []


def test_unknown_fields_uses_the_table() -> None:
    table = FieldMap({"wazuh": frozenset({"eventid"})})
    tree = Clause("EventID", "eq", 1)
    assert unknown_fields(tree, "wazuh", table) == []
    assert unknown_fields(tree, "elastic", table) == ["EventID"]


def test_convert_uses_the_same_warning_as_the_cli() -> None:
    from sigma_forge.load import read_yaml

    doc = read_yaml(str(RULES / "win_failed_logon.yml"))
    assert not [w for w in convert(doc, "wazuh").warnings if "tabla de campos" in w]


def test_missing_table(tmp_path: Path) -> None:
    with pytest.raises(FieldMapError, match="no encuentro la tabla de campos"):
        load_fieldmap(tmp_path / "no_existe.yml")


def test_table_without_campos(tmp_path: Path) -> None:
    path = tmp_path / "fieldmap.yml"
    path.write_text("otra_cosa: 1\n", encoding="utf-8")
    with pytest.raises(FieldMapError, match="necesita la clave `campos`"):
        load_fieldmap(path)


def test_table_that_is_not_a_map(tmp_path: Path) -> None:
    path = tmp_path / "fieldmap.yml"
    path.write_text("- EventID\n", encoding="utf-8")
    with pytest.raises(FieldMapError, match="debe ser un mapa"):
        load_fieldmap(path)


def test_table_entry_that_is_not_a_map(tmp_path: Path) -> None:
    path = tmp_path / "fieldmap.yml"
    path.write_text("campos:\n  EventID: win.eventdata.EventID\n", encoding="utf-8")
    with pytest.raises(FieldMapError, match="debe ser un mapa por destino"):
        load_fieldmap(path)


def test_table_with_broken_yaml(tmp_path: Path) -> None:
    path = tmp_path / "fieldmap.yml"
    path.write_text("campos: [\n", encoding="utf-8")
    with pytest.raises(FieldMapError, match="no es YAML válido"):
        load_fieldmap(path)


def test_table_with_a_field_that_exists_nowhere(tmp_path: Path) -> None:
    path = tmp_path / "fieldmap.yml"
    path.write_text("campos:\n  EventID:\n    wazuh: ~\n", encoding="utf-8")
    table = load_fieldmap(path)
    assert not table.exists("EventID", "wazuh")


def test_packaged_table_lives_next_to_the_module() -> None:
    assert FIELDMAP_PATH.exists()
    assert FIELDMAP_PATH.parent.name == "sigma_forge"
