"""Unit tests for the condition parser and the rule tree."""

from __future__ import annotations

import pytest

from sigma_forge.condition import (
    And,
    ConditionError,
    Negate,
    Of,
    Or,
    Ref,
    parse_condition,
    references,
)
from sigma_forge.tree import AllOf, AnyOf, Clause, Not, build_tree


def test_single_reference() -> None:
    assert parse_condition("selection") == Ref("selection")


def test_and_or_precedence() -> None:
    parsed = parse_condition("a and b or c")
    assert parsed == Or(And(Ref("a"), Ref("b")), Ref("c"))


def test_parentheses_and_not() -> None:
    parsed = parse_condition("not (a or b) and c")
    assert parsed == And(Negate(Or(Ref("a"), Ref("b"))), Ref("c"))


def test_one_of_and_all_of() -> None:
    assert parse_condition("1 of selection_*") == Of("one", "selection_*")
    assert parse_condition("all of them") == Of("all", "them")


def test_keywords_are_case_insensitive() -> None:
    assert parse_condition("A AND NOT B") == And(Ref("A"), Negate(Ref("B")))


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("", "vacía"),
        ("selection and", "esperaba un nombre de selección"),
        ("(selection", "falta un `)`"),
        ("1 selection", "`1` solo se admite"),
        ("all selection", "`all` solo se admite"),
        ("1 of", "`of` necesita"),
        ("help me", "token inesperado"),
        ("selection selection", "token inesperado"),
    ],
)
def test_rejects_bad_conditions(text: str, fragment: str) -> None:
    with pytest.raises(ConditionError) as excinfo:
        parse_condition(text)
    assert fragment in str(excinfo.value)


def test_references_collects_every_name() -> None:
    parsed = parse_condition("not a and (b or 1 of c*)")
    assert references(parsed) == ["a", "b", "c*"]


def _tree(rule: dict[str, object]) -> tuple[object, list[str]]:
    warn: list[str] = []
    tree = build_tree(rule, warn)
    return tree, warn


def test_them_expands_to_all_selections() -> None:
    rule = {
        "detection": {
            "sel_a": {"A": 1},
            "sel_b": {"B": 2},
            "condition": "all of them",
        }
    }
    tree, warn = _tree(rule)
    assert warn == []
    assert tree == AllOf((Clause("A", "eq", 1), Clause("B", "eq", 2)))


def test_one_of_them_builds_any_of() -> None:
    rule = {
        "detection": {
            "sel_a": {"A": 1},
            "sel_b": {"B": 2},
            "condition": "1 of them",
        }
    }
    tree, _ = _tree(rule)
    assert isinstance(tree, AnyOf)


def test_list_of_maps_is_any_of() -> None:
    rule = {
        "detection": {
            "selection": [{"A": 1}, {"B": 2}],
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert isinstance(tree, AnyOf)
    assert warn == []


def test_keyword_selection_is_reported() -> None:
    rule = {"detection": {"selection": "mimikatz", "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree is None
    assert any("palabra clave" in message for message in warn)


def test_cidr_modifier_builds_clause() -> None:
    rule = {"detection": {"selection": {"dst_ip|cidr": "10.0.0.0/8"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree == Clause("dst_ip", "cidr", "10.0.0.0/8")
    assert warn == []


def test_unsupported_modifier_is_reported() -> None:
    rule = {"detection": {"selection": {"A|expand": "x"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree is None
    assert any("traduzco" in message for message in warn)


def test_base64_modifier_is_supported() -> None:
    rule = {"detection": {"selection": {"A|base64": "SQBFAFgA"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree == Clause("A", "eq", "U1FCRkFGZ0E=")
    assert warn == []


def test_base64offset_modifier_expands_to_three_variants() -> None:
    rule = {"detection": {"selection": {"A|base64offset": "IEX"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert isinstance(tree, AnyOf)
    assert len(tree.options) == 3
    assert warn == []


def test_keywords_selection_is_reported() -> None:
    rule = {
        "detection": {
            "selection": {"A": 1},
            "keywords": ["mimikatz"],
            "condition": "selection and keywords",
        }
    }
    tree, warn = _tree(rule)
    assert tree == Clause("A", "eq", 1)
    assert any("detection.keywords" in message for message in warn)


def test_combined_operators_are_reported() -> None:
    rule = {"detection": {"selection": {"A|contains|startswith": "x"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree is None
    assert any("combina varios operadores" in message for message in warn)


def test_contains_all_is_one_and_group() -> None:
    rule = {
        "detection": {
            "selection": {"A|contains|all": ["x", "y"]},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert tree == AllOf((Clause("A", "contains", "x"), Clause("A", "contains", "y")))
    assert warn == []


def test_endswith_all_is_one_and_group() -> None:
    rule = {
        "detection": {
            "selection": {"A|endswith|all": ["\\a.exe", "\\b.exe"]},
            "condition": "selection",
        }
    }
    tree, _ = _tree(rule)
    assert tree == AllOf((Clause("A", "endswith", "\\a.exe"), Clause("A", "endswith", "\\b.exe")))


def test_negated_group() -> None:
    rule = {
        "detection": {
            "selection": {"A": 1},
            "filter_a": {"B": 2},
            "filter_b": {"C": 3},
            "condition": "selection and not (filter_a or filter_b)",
        }
    }
    tree, warn = _tree(rule)
    assert tree == AllOf(
        (Clause("A", "eq", 1), Not(AnyOf((Clause("B", "eq", 2), Clause("C", "eq", 3)))))
    )
    assert warn == []


def test_missing_selection_in_condition_is_dropped_with_warning() -> None:
    rule = {"detection": {"selection": {"A": 1}, "condition": "selection and missing"}}
    tree, warn = _tree(rule)
    assert tree == Clause("A", "eq", 1)
    assert any("se omite" in message for message in warn)


def test_negated_selection() -> None:
    rule = {
        "detection": {
            "selection": {"A": 1},
            "filter": {"B": 2},
            "condition": "selection and not filter",
        }
    }
    tree, _ = _tree(rule)
    assert tree == AllOf((Clause("A", "eq", 1), Not(Clause("B", "eq", 2))))


def test_all_modifier_and_value_list() -> None:
    rule = {
        "detection": {
            "selection": {"A|contains|all": ["x", "y"]},
            "condition": "selection",
        }
    }
    tree, _ = _tree(rule)
    assert isinstance(tree, AllOf)

    rule = {"detection": {"selection": {"A": ["x", "y"]}, "condition": "selection"}}
    tree, _ = _tree(rule)
    assert isinstance(tree, AnyOf)


def test_empty_selection_is_reported() -> None:
    rule = {"detection": {"selection": [], "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree is None
    assert any("vacía" in message for message in warn)


def test_unparseable_condition_in_tree() -> None:
    rule = {"detection": {"selection": {"A": 1}, "condition": "selection and"}}
    tree, warn = _tree(rule)
    assert tree is None
    assert any("no puedo interpretar" in message for message in warn)


def test_comparison_modifier_is_supported() -> None:
    rule = {"detection": {"selection": {"A|gt": 5}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree == Clause("A", "gt", 5)
    assert warn == []


def test_comparison_modifiers_store_operator() -> None:
    for op in ("gt", "gte", "lt", "lte"):
        rule = {"detection": {"selection": {"A|" + op: 7}, "condition": "selection"}}
        tree, warn = _tree(rule)
        assert tree == Clause("A", op, 7), op
        assert warn == []


def test_comparison_with_float_value() -> None:
    rule = {"detection": {"selection": {"A|lte": 3.5}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree == Clause("A", "lte", 3.5)
    assert warn == []


def test_comparison_with_string_value() -> None:
    rule = {"detection": {"selection": {"A|gt": "abc"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree == Clause("A", "gt", "abc")
    assert warn == []


def test_exists_modifier_is_supported() -> None:
    rule = {"detection": {"selection": {"A|exists": True}, "condition": "selection"}}
    tree, warn = _tree(rule)
    from sigma_forge.tree import Clause

    assert tree == Clause("A", "exists", True)
    assert warn == []


def test_combined_comparison_operators_are_rejected() -> None:
    rule = {"detection": {"selection": {"A|gt|lt": 5}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree is None
    assert any("traduzco" in message for message in warn)


def test_windash_modifier_expands_to_five_variants() -> None:
    rule = {
        "detection": {
            "selection": {"A|windash": "-enc"},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert isinstance(tree, AnyOf)
    assert len(tree.options) == 5
    assert {clause.value for clause in tree.options} == {
        "-enc",
        "/enc",
        "\u2013enc",
        "\u2014enc",
        "\u2015enc",
    }
    assert warn == []


def test_windash_modifier_combines_with_contains() -> None:
    rule = {
        "detection": {
            "selection": {"A|windash|contains": "-enc"},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert isinstance(tree, AnyOf)
    assert all(clause.op == "contains" for clause in tree.options)
    assert warn == []


def test_windash_modifier_rejects_base64() -> None:
    rule = {
        "detection": {
            "selection": {"A|windash|base64": "-enc"},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert tree is None
    assert any("combina `windash` con `base64`" in message for message in warn)


def test_windash_modifier_rejects_non_text_operator() -> None:
    rule = {
        "detection": {
            "selection": {"A|windash|gt": 1},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert tree is None
    assert any("no es de texto" in message for message in warn)


def test_wide_base64_encodes_utf16le() -> None:
    rule = {"detection": {"selection": {"A|wide|base64": "test"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree == Clause("A", "eq", "dABlAHMAdAA=")
    assert warn == []


@pytest.mark.parametrize("modifier", ["wide", "utf16", "utf16le"])
def test_utf16_aliases_encode_utf16le(modifier: str) -> None:
    rule = {
        "detection": {
            "selection": {"A|" + modifier + "|base64|contains": "test"},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert tree == Clause("A", "contains", "dABlAHMAdAA=")
    assert warn == []


def test_utf16be_uses_big_endian() -> None:
    rule = {"detection": {"selection": {"A|utf16be|base64": "test"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree == Clause("A", "eq", "AHQAZQBzAHQ=")
    assert warn == []


def test_wide_base64offset_expands_to_three_variants() -> None:
    rule = {
        "detection": {
            "selection": {"A|wide|base64offset|contains": "test"},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert isinstance(tree, AnyOf)
    assert [clause.value for clause in tree.options] == ["dABlAHMAdA", "QAZQBzAHQA", "0AGUAcwB0A"]
    assert all(clause.op == "contains" for clause in tree.options)
    assert warn == []


def test_wide_without_base64_is_omitted_with_warning() -> None:
    rule = {"detection": {"selection": {"A|wide": "test"}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree is None
    assert any("wide`/`utf16" in message and "base64" in message for message in warn)


def test_wide_with_windash_is_omitted_with_warning() -> None:
    rule = {
        "detection": {
            "selection": {"A|wide|windash": "-enc"},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert tree is None
    assert any("combina `wide`/`utf16` con `windash`" in message for message in warn)


def test_wide_base64_with_list_and_all() -> None:
    rule = {
        "detection": {
            "selection": {"A|wide|base64|all": ["test", "IEX"]},
            "condition": "selection",
        }
    }
    tree, warn = _tree(rule)
    assert isinstance(tree, AllOf)
    assert [clause.value for clause in tree.options] == ["dABlAHMAdAA=", "SQBFAFgA"]
    assert warn == []


def test_wide_base64_skips_non_string_values() -> None:
    rule = {"detection": {"selection": {"A|wide|base64": ["test", 5]}, "condition": "selection"}}
    tree, warn = _tree(rule)
    assert tree == Clause("A", "eq", "dABlAHMAdAA=")
    assert warn == []
