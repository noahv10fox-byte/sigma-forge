"""Translate the rule tree to an Elasticsearch query (JSON DSL)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from ..tree import AllOf, AnyOf, Clause, Node, Not


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _escape_wildcard(text: str) -> str:
    out: list[str] = []
    for char in text:
        out.append("\\" + char if char in "*?\\" else char)
    return "".join(out)


def _clause(node: Clause, warn: list[str]) -> dict[str, Any]:
    field = node.field
    if node.op == "eq":
        return {"term": {field: node.value}}
    if node.op == "contains":
        warn.append(
            f"`{field}|contains` se traduce a `wildcard`; en campos `text` el analizador "
            "puede cambiar el resultado"
        )
        return {"wildcard": {field: {"value": "*" + _escape_wildcard(_text(node.value)) + "*"}}}
    if node.op == "startswith":
        warn.append(
            f"`{field}|startswith` se traduce a `wildcard`; en campos `text` el analizador "
            "puede cambiar el resultado"
        )
        return {"wildcard": {field: {"value": _escape_wildcard(_text(node.value)) + "*"}}}
    if node.op == "endswith":
        warn.append(
            f"`{field}|endswith` se traduce a `wildcard`; en campos `text` el analizador "
            "puede cambiar el resultado"
        )
        return {"wildcard": {field: {"value": "*" + _escape_wildcard(_text(node.value))}}}
    if node.op in ("gt", "gte", "lt", "lte"):
        return {"range": {field: {node.op: node.value}}}
    if node.op == "exists":
        if bool(node.value):
            return {"exists": {"field": field}}
        return {"bool": {"must_not": [{"exists": {"field": field}}]}}
    if node.op == "cidr":
        try:
            network = ipaddress.ip_network(str(node.value), strict=False)
        except ValueError:
            warn.append(f"`{field}|cidr` no es un CIDR válido: `{node.value}`")
            return {"term": {field: node.value}}
        return {
            "range": {
                field: {
                    "gte": str(network.network_address),
                    "lte": str(network.broadcast_address),
                }
            }
        }
    warn.append(f"`{field}|re` se traduce a `regexp`; el coste es mayor que un `term`")
    return {"regexp": {field: {"value": _text(node.value)}}}


def _node(node: Node, warn: list[str]) -> dict[str, Any] | None:
    if isinstance(node, Clause):
        return _clause(node, warn)
    if isinstance(node, Not):
        child = _node(node.child, warn)
        return None if child is None else {"bool": {"must_not": [child]}}

    parts = [part for part in (_node(option, warn) for option in node.options) if part is not None]
    if not parts:
        return None
    if len(parts) == 1:
        return parts[0]
    if isinstance(node, AllOf):
        return {"bool": {"filter": parts}}
    assert isinstance(node, AnyOf)
    return {"bool": {"should": parts, "minimum_should_match": 1}}


def render(root: Node | None, rule: dict[str, Any], warn: list[str]) -> str:
    body = _node(root, warn) if root is not None else None
    if body is None:
        warn.append(
            "no queda ninguna cláusula traducible: la consulta coincide con todos los "
            "documentos; no la uses en producción"
        )
        body = {"match_all": {}}
    return json.dumps({"query": body}, indent=2, ensure_ascii=False)
