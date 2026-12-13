"""Performance and size limits: a corpus of 200 rules stays well under 10 s."""

from __future__ import annotations

import time
import uuid
from pathlib import Path

import pytest

from sigma_forge import cli, load
from sigma_forge.cli import main

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "tests" / "rules"

#: Generated rules per run. Enough to notice a slow parser, small enough for CI.
RULE_COUNT = 200
#: Loose limit: a full run takes about a second on a normal laptop.
LIMIT_SECONDS = 10.0

TEMPLATE = """title: Generated Rule {index}
id: {rule_id}
status: test
description: Regla generada por el test de rendimiento, número {index}.
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: {index}
    Image|endswith: \\\\tool{index}.exe
  filter_noise:
    CommandLine|contains: excluido-{index}
  condition: selection and not filter_noise
level: medium
"""


def write_corpus(directory: Path, count: int = RULE_COUNT) -> list[Path]:
    paths: list[Path] = []
    for index in range(count):
        body = TEMPLATE.format(index=index, rule_id=uuid.UUID(int=index))
        path = directory / f"gen_{index:03d}.yml"
        path.write_text(body, encoding="utf-8")
        paths.append(path)
    return paths


def test_200_generated_rules_under_ten_seconds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = write_corpus(tmp_path)
    assert len(paths) == RULE_COUNT

    start = time.perf_counter()
    for path in paths:
        assert main(["validate", str(path)]) == cli.EXIT_OK
        assert main(["convert", str(path), "--target", "all", "--format", "json"]) == cli.EXIT_OK
    elapsed = time.perf_counter() - start

    captured = capsys.readouterr()
    assert captured.err == ""
    assert elapsed < LIMIT_SECONDS, f"{len(paths)} reglas tardaron {elapsed:.2f} s"


def test_lint_reads_the_whole_corpus(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_corpus(tmp_path)
    start = time.perf_counter()
    code = main(["lint", str(tmp_path)])
    elapsed = time.perf_counter() - start
    out = capsys.readouterr().out
    assert code == cli.EXIT_OK
    assert f"Total: {RULE_COUNT} reglas" in out
    assert elapsed < LIMIT_SECONDS, f"lint tardó {elapsed:.2f} s"


def test_big_generated_rule_is_rejected_by_validate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "grande.yml"
    body = (RULES / "win_failed_logon.yml").read_text(encoding="utf-8")
    padding = "# " + "x" * load.MAX_RULE_BYTES + "\n"
    path.write_text(body + padding, encoding="utf-8")
    assert path.stat().st_size > load.MAX_RULE_BYTES
    code = main(["validate", str(path)])
    captured = capsys.readouterr()
    assert code == cli.EXIT_INVALID
    assert "el límite es 1 MiB" in captured.err or "el límite es 1 MiB" in captured.out


def test_size_limit_is_the_same_for_every_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "grande.yml"
    path.write_text("title: " + "x" * load.MAX_RULE_BYTES, encoding="utf-8")
    for args in (
        ["validate", str(path)],
        ["convert", str(path), "--target", "wazuh"],
        ["convert", str(path), "--target", "all"],
    ):
        assert main(args) == cli.EXIT_INVALID
        captured = capsys.readouterr()
        assert "el límite es 1 MiB" in captured.out + captured.err

    directory = tmp_path / "lote"
    directory.mkdir()
    (directory / "grande.yml").write_bytes(path.read_bytes())
    assert main(["lint", str(directory)]) == cli.EXIT_INVALID
    captured = capsys.readouterr()
    assert "el límite es 1 MiB" in captured.out
