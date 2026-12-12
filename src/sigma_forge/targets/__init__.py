"""Target translators."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..tree import Node
from . import elastic, suricata, wazuh

TARGETS = ("wazuh", "suricata", "elastic")

Renderer = Callable[[Node | None, dict[str, Any], list[str]], str]

RENDERERS: dict[str, Renderer] = {
    "wazuh": wazuh.render,
    "suricata": suricata.render,
    "elastic": elastic.render,
}

__all__ = ["RENDERERS", "TARGETS"]
