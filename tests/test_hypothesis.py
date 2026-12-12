"""Property tests: random input never crashes, it only fails in a controlled way."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sigma_forge import cli
from sigma_forge.cli import main
from sigma_forge.condition import ConditionError, parse_condition
from sigma_forge.problems import has_errors
from sigma_forge.targets import TARGETS
from sigma_forge.translate import convert
from sigma_forge.tree import build_tree
from sigma_forge.validate import validate_rule

TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)))
SCALAR = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | TEXT
DOCUMENT = st.recursive(
    SCALAR,
    lambda children: st.lists(children, max_size=3) | st.dictionaries(TEXT, children, max_size=4),
    max_leaves=12,
)
SEVERITIES = {"error", "aviso"}


@given(TEXT)
@settings(max_examples=300, deadline=None)
def test_parser_only_raises_condition_error(text: str) -> None:
    try:
        parse_condition(text)
    except ConditionError:
        return


@given(DOCUMENT)
@settings(max_examples=200, deadline=None)
def test_validate_gives_only_known_problems(doc: object) -> None:
    problems = validate_rule(doc)
    for problem in problems:
        assert problem.severity in SEVERITIES
        assert problem.message
        assert problem.render().startswith("  ")


@given(DOCUMENT)
@settings(max_examples=200, deadline=None)
def test_build_tree_accepts_random_rules(doc: object) -> None:
    warn: list[str] = []
    if not isinstance(doc, dict):
        assert build_tree({}, warn) is None
        return
    build_tree(doc, warn)  # type: ignore[arg-type]  # claves de cualquier tipo, a propósito
    for message in warn:
        assert isinstance(message, str) and message


@given(DOCUMENT)
@settings(max_examples=200, deadline=None)
def test_valid_random_rule_always_converts(doc: object) -> None:
    if not isinstance(doc, dict):
        return
    if has_errors(validate_rule(doc)):
        return
    for target in TARGETS:
        conversion = convert(doc, target)
        assert isinstance(conversion.query, str)
        assert conversion.target == target


@pytest.fixture(scope="module")
def scratch(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("hypothesis")


@given(TEXT)
@settings(
    max_examples=60,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_cli_validate_has_no_traceback(
    scratch: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    path = scratch / "regla.yml"
    path.write_text(text, encoding="utf-8")
    code = main(["validate", str(path)])
    captured = capsys.readouterr()
    assert code in (cli.EXIT_OK, cli.EXIT_INVALID)
    assert "Traceback" not in captured.out + captured.err


@given(TEXT)
@settings(
    max_examples=60,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_cli_convert_has_no_traceback(
    scratch: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    path = scratch / "regla.yml"
    path.write_text(text, encoding="utf-8")
    code = main(["convert", str(path), "--target", "elastic", "--format", "json"])
    captured = capsys.readouterr()
    assert code in (cli.EXIT_OK, cli.EXIT_INVALID)
    assert "Traceback" not in captured.out + captured.err
