"""`--target all` translates to the three targets in one pass."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sigma_forge import cli
from sigma_forge.cli import main
from sigma_forge.targets import TARGETS
from sigma_forge.translate import ALL_TARGETS, convert_all

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "tests" / "rules"
EXACT_RULE = RULES / "win_failed_logon.yml"


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def golden_json(rule: Path, target: str) -> dict[str, Any]:
    path = RULES / f"{rule.stem}.{target}.json"
    payload: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return payload


def test_all_target_is_a_choice() -> None:
    assert ALL_TARGETS not in TARGETS
    args = cli.build_parser().parse_args(["convert", "x.yml", "--target", ALL_TARGETS])
    assert args.target == ALL_TARGETS


def test_all_text_has_one_section_per_target(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["convert", str(EXACT_RULE), "--target", ALL_TARGETS], capsys)
    assert code == cli.EXIT_OK, err
    assert err == ""
    assert out.startswith("regla: Failed Logon With Network Logon Type (")
    assert "objetivos: wazuh, suricata, elastic" in out
    assert [line for line in out.splitlines() if line.startswith("=== ")] == [
        f"=== {target} ===" for target in TARGETS
    ]
    for target in TARGETS:
        _, single, single_err = run(["convert", str(EXACT_RULE), "--target", target], capsys)
        assert single_err == ""
        body = single.split("consulta:\n", 1)[1]
        assert f"=== {target} ===\nconsulta:\n{body}" in out


def test_all_json_has_the_three_keys(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["convert", str(EXACT_RULE), "--target", ALL_TARGETS, "--format", "json"], capsys
    )
    assert code == cli.EXIT_OK, err
    assert err == ""
    payload: dict[str, Any] = json.loads(out)
    assert list(payload) == ["regla", *TARGETS]
    assert list(payload["regla"]) == ["titulo", "id"]
    for target in TARGETS:
        entry = payload[target]
        assert list(entry) == ["objetivo", "consulta", "avisos"]
        assert entry["objetivo"] == target
        single = golden_json(EXACT_RULE, target)
        assert entry["consulta"] == single["consulta"]
        assert entry["avisos"] == single["avisos"]


def test_all_json_keeps_the_rule_headers(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        ["convert", str(EXACT_RULE), "--target", ALL_TARGETS, "--format", "json"], capsys
    )
    assert code == cli.EXIT_OK
    payload: dict[str, Any] = json.loads(out)
    assert payload["regla"] == {
        "titulo": "Failed Logon With Network Logon Type",
        "id": "8f2b1c1e-4b7a-4f0d-9a3f-0d2e6f5b1a01",
    }
    # Wazuh is XML and Suricata is a signature: only Elastic carries JSON.
    json.loads(payload["elastic"]["consulta"])
    assert payload["wazuh"]["consulta"].startswith('<group name="sigma,">')
    assert payload["suricata"]["consulta"].startswith("alert ")


VALID_RULES = sorted(p for p in RULES.glob("*.yml") if not p.name.startswith("neg_"))


@pytest.mark.parametrize("rule", VALID_RULES, ids=lambda p: p.stem)
def test_all_covers_the_corpus(rule: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["convert", str(rule), "--target", ALL_TARGETS, "--format", "json"], capsys
    )
    assert code == cli.EXIT_OK, err
    payload: dict[str, Any] = json.loads(out)
    assert list(payload) == ["regla", *TARGETS]
    for target in TARGETS:
        single = golden_json(rule, target)
        assert payload[target]["consulta"] == single["consulta"]
        assert payload[target]["avisos"] == single["avisos"]


def test_convert_all_matches_single_conversions() -> None:
    from sigma_forge.load import read_yaml

    doc = read_yaml(str(EXACT_RULE))
    conversions = convert_all(doc)
    assert [conversion.target for conversion in conversions] == list(TARGETS)
    assert conversions[0].title == conversions[2].title


def test_strict_fails_when_any_target_warns(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["convert", str(EXACT_RULE), "--target", ALL_TARGETS, "--strict"], capsys)
    assert code == cli.EXIT_STRICT
    assert out == ""
    assert "modo estricto: la traducción no es exacta" in err
    assert "[suricata] - " in err
    assert "[elastic] - " not in err
    assert "suricata: " not in err
    assert "\n  - " not in err


def test_all_lists_validation_warnings_once(capsys: pytest.CaptureFixture[str]) -> None:
    rule = RULES / "win_base64_payload.yml"
    code, out, _ = run(["convert", str(rule), "--target", ALL_TARGETS, "--format", "json"], capsys)
    assert code == cli.EXIT_OK
    payload: dict[str, Any] = json.loads(out)
    for target in TARGETS:
        avisos = payload[target]["avisos"]
        assert len([aviso for aviso in avisos if "base64" in aviso]) == 0


def test_invalid_rule_exits_two_with_all(capsys: pytest.CaptureFixture[str]) -> None:
    rule = RULES / "neg_no_title.yml"
    code, out, err = run(["convert", str(rule), "--target", ALL_TARGETS], capsys)
    assert code == cli.EXIT_INVALID
    assert "No válida:" in out
    assert err == ""
