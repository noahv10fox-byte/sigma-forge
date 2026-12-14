"""Translate the rule tree to a Suricata signature.

Suricata looks at network traffic, Sigma looks at log events. The translation is
always approximate, so every signature carries a warning.
"""

from __future__ import annotations

import hashlib
from typing import Any

from ..tree import AllOf, AnyOf, Clause, Node, Not, conjuncts

#: Sigma-ish field name -> (Suricata buffer, protocol).
BUFFERS: dict[str, tuple[str, str]] = {
    "dns.query": ("dns.query", "dns"),
    "query": ("dns.query", "dns"),
    "url": ("http.uri", "http"),
    "uri": ("http.uri", "http"),
    "c-uri": ("http.uri", "http"),
    "cs-uri": ("http.uri", "http"),
    "method": ("http.method", "http"),
    "cs-method": ("http.method", "http"),
    "user_agent": ("http.user_agent", "http"),
    "c-useragent": ("http.user_agent", "http"),
    "cs-useragent": ("http.user_agent", "http"),
    "hostname": ("http.host", "http"),
    "cs-host": ("http.host", "http"),
    "referer": ("http.referer", "http"),
    "cs-referer": ("http.referer", "http"),
}

ALWAYS_APPROXIMATE = (
    "Suricata inspecciona tráfico de red, no eventos de log: la firma es aproximada"
)


class Unsupported(Exception):
    """The clause cannot be expressed in one Suricata signature."""


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def signature_id(rule: dict[str, Any]) -> int:
    """Return a stable sid above the local range (>= 1000000)."""
    seed = str(rule.get("id", "")) + "|" + str(rule.get("title", ""))
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return 1_000_000 + int(digest[:6], 16) % 89_000_000


def _escape_content(text: str) -> str:
    out: list[str] = []
    for char in text:
        if char in '"|;':
            out.append("|" + format(ord(char), "02x") + "|")
        else:
            out.append(char)
    return "".join(out)


def _escape_msg(text: str) -> str:
    return text.replace('"', "'")


def _buffer(field: str, warn: list[str]) -> tuple[str | None, str | None]:
    entry = BUFFERS.get(field.lower())
    if entry is not None:
        return entry
    warn.append(
        f"el campo `{field}` no tiene equivalente en Suricata: se busca el valor en el "
        "payload, sin comprobar el nombre del campo"
    )
    return (None, None)


def _option(clause: Clause, negated: bool, warn: list[str]) -> tuple[str, str | None]:
    """Return ``(option text, protocol)`` for one clause."""
    if clause.op in ("gt", "gte", "lt", "lte"):
        raise Unsupported(f"comparación `{clause.op}`: Suricata no la expresa en una firma")
    if clause.op == "exists":
        raise Unsupported("modificador `exists`: Suricata no la expresa en una firma")
    if clause.op == "cidr":
        raise Unsupported("modificador `cidr`: Suricata no la expresa en una firma")
    buffer, protocol = _buffer(clause.field, warn)
    value = _text(clause.value)
    suffix = f" {buffer};" if buffer else ""
    if clause.op == "re":
        mark = "!" if negated else ""
        return f'pcre:{mark}"/{value}/";{suffix}', protocol
    if clause.op == "endswith":
        warn.append(
            f"`{clause.field}|endswith` no se puede anclar al final en Suricata: queda una "
            "coincidencia parcial"
        )
    if clause.op == "eq" and not negated:
        warn.append(
            f"`{clause.field}` se compara como bytes en el flujo; la igualdad de Sigma no se "
            "conserva al cien por cien"
        )
    option = f'content:{"!" if negated else ""}"{_escape_content(value)}";{suffix}'
    if clause.op == "startswith":
        option += " offset:0;"
    return option, protocol


def _options(node: Node, warn: list[str]) -> tuple[list[str], list[str]]:
    if isinstance(node, Clause):
        option, protocol = _option(node, False, warn)
        return [option], [protocol] if protocol else []
    if isinstance(node, Not):
        child = node.child
        if not isinstance(child, Clause):
            raise Unsupported("negación de un grupo: Suricata no la expresa en una firma")
        option, protocol = _option(child, True, warn)
        return [option], [protocol] if protocol else []
    if isinstance(node, AllOf):
        options: list[str] = []
        protocols: list[str] = []
        for child in node.options:
            part, part_protocols = _options(child, warn)
            options.extend(part)
            protocols.extend(part_protocols)
        return options, protocols

    assert isinstance(node, AnyOf)
    if len(node.options) == 1:
        return _options(node.options[0], warn)
    raise Unsupported(
        "OR: Suricata une las opciones de una firma con AND; un OR necesita varias firmas"
    )


def render(root: Node | None, rule: dict[str, Any], warn: list[str]) -> str:
    warn.append(ALWAYS_APPROXIMATE)
    options: list[str] = []
    protocols: list[str] = []
    for part in conjuncts(root):
        try:
            part_options, part_protocols = _options(part, warn)
        except Unsupported as exc:
            warn.append(f"cláusula no traducible a Suricata: {exc}")
            continue
        options.extend(part_options)
        protocols.extend(part_protocols)

    protocol = "dns" if "dns" in protocols else ("http" if "http" in protocols else "tcp")
    title = _escape_msg(str(rule.get("title", "")))
    parts = [f'msg:"Sigma: {title}"']
    parts.extend(options)
    parts.append(f"sid:{signature_id(rule)};")
    parts.append("rev:1")
    signature = f"alert {protocol} any any -> any any ({' '.join(parts)};)"
    if not options:
        warn.append(
            "la firma queda desactivada (comentada) porque no tiene condiciones traducibles; "
            "escríbela a mano"
        )
        return "# " + signature
    return signature
