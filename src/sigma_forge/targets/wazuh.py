"""Translate the rule tree to a Wazuh custom rule (XML).

A Wazuh rule ANDs its `<field>` elements, so only conjunctions can be expressed
in one rule. Anything else is reported, never guessed.
"""

from __future__ import annotations

import hashlib
from typing import Any

from ..tree import AllOf, AnyOf, Clause, Node, Not, conjuncts

LEVELS = {
    "informational": 3,
    "low": 6,
    "medium": 8,
    "high": 10,
    "critical": 12,
}
DEFAULT_LEVEL = 7


class Unsupported(Exception):
    """The clause cannot be expressed in a single Wazuh rule."""


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def danger_level(rule: dict[str, Any]) -> int:
    level = rule.get("level")
    if isinstance(level, str):
        return LEVELS.get(level.strip().lower(), DEFAULT_LEVEL)
    return DEFAULT_LEVEL


def rule_id(rule: dict[str, Any]) -> int:
    """Return a stable custom rule id in the Wazuh local range 100000-119999."""
    seed = str(rule.get("id", "")) + "|" + str(rule.get("title", ""))
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return 100_000 + int(digest[:6], 16) % 20_000


ERE_SPECIALS = frozenset("\\.^$|?*+()[]{}")


def _literal(text: str) -> str:
    """Escape an ERE literal without adding noise such as ``\\ ``."""
    return "".join("\\" + char if char in ERE_SPECIALS else char for char in text)


def _regex(clause: Clause) -> str:
    if clause.op in ("gt", "gte", "lt", "lte"):
        raise Unsupported(f"comparación `{clause.op}`: Wazuh no la expresa en un único `<field>`")
    if clause.op == "exists":
        raise Unsupported("modificador `exists`: Wazuh no lo expresa en un único `<field>`")
    if clause.op == "cidr":
        raise Unsupported("modificador `cidr`: Wazuh no lo expresa en un único `<field>`")
    if clause.op == "re":
        return _text(clause.value)
    literal = _literal(_text(clause.value))
    if clause.op == "eq":
        return "^" + literal + "$"
    if clause.op == "startswith":
        return "^" + literal
    if clause.op == "endswith":
        return literal + "$"
    return literal


def _field_name(field: str, product: str | None) -> str:
    if product == "windows" and not field.startswith("win."):
        return "win.eventdata." + field
    return field


def _same_field(node: AnyOf) -> str | None:
    fields = {option.field for option in node.options if isinstance(option, Clause)}
    if len(fields) != 1 or len(node.options) == 0:
        return None
    if any(not isinstance(option, Clause) for option in node.options):
        return None
    return fields.pop()


def _flatten(node: Node, product: str | None) -> list[tuple[str, str, bool]]:
    """Return ``(field, regex, negated)`` requirements."""
    if isinstance(node, Clause):
        return [(_field_name(node.field, product), _regex(node), False)]
    if isinstance(node, Not):
        child = node.child
        if isinstance(child, Clause):
            return [(_field_name(child.field, product), _regex(child), True)]
        raise Unsupported("negación de un grupo: Wazuh no la expresa en un único `<field>`")
    if isinstance(node, AllOf):
        out: list[tuple[str, str, bool]] = []
        for option in node.options:
            out.extend(_flatten(option, product))
        return out

    assert isinstance(node, AnyOf)
    field = _same_field(node)
    if field is None:
        raise Unsupported(
            "OR entre campos distintos: una regla Wazuh solo combina sus campos con AND"
        )
    patterns = [_regex(option) for option in node.options if isinstance(option, Clause)]
    return [(_field_name(field, product), "(?:" + "|".join(patterns) + ")", False)]


def _xml_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _xml_attr(text: str) -> str:
    return _xml_text(text).replace('"', "&quot;")


def render(root: Node | None, rule: dict[str, Any], warn: list[str]) -> str:
    logsource = rule.get("logsource")
    product: str | None = None
    if isinstance(logsource, dict) and isinstance(logsource.get("product"), str):
        product = logsource["product"]
    if product != "windows":
        warn.append(
            "el logsource no es de Windows: los campos no se mapean al árbol de eventos de "
            "Wazuh, se usan tal cual y conviene revisarlos"
        )

    requirements: list[tuple[str, str, bool]] = []
    for part in conjuncts(root):
        try:
            requirements.extend(_flatten(part, product))
        except Unsupported as exc:
            warn.append(f"cláusula no traducible a Wazuh: {exc}")

    fields = [field for field, _, _ in requirements]
    for field in sorted({field for field in fields if fields.count(field) > 1}):
        warn.append(f"hay más de una condición sobre `{field}`; Wazuh puede necesitar fusionarlas")

    title = _xml_text(str(rule.get("title", "")))
    lines = ['<group name="sigma,">']
    if not requirements:
        warn.append(
            "la regla queda desactivada (comentada) porque no tiene condiciones traducibles; "
            "escríbela a mano"
        )
        lines.append("  <!-- sigma-forge: sin condiciones traducibles; regla desactivada")
        lines.append(f'  <rule id="{rule_id(rule)}" level="{danger_level(rule)}">')
        lines.append(f"    <description>Sigma: {title}</description>")
        lines.append("  </rule>")
        lines.append("  -->")
        lines.append("</group>")
        return "\n".join(lines)

    lines.append(f'  <rule id="{rule_id(rule)}" level="{danger_level(rule)}">')
    for field, pattern, negated in requirements:
        negate = ' negate="yes"' if negated else ""
        name = _xml_attr(field)
        body = _xml_text(pattern)
        lines.append(f'    <field name="{name}" type="pcre2"{negate}>{body}</field>')
    lines.append(f"    <description>Sigma: {title}</description>")
    lines.append("  </rule>")
    lines.append("</group>")
    return "\n".join(lines)
