"""Tiny YAML emitter for the generated OpenAPI document.

The documents we emit are regular dict/list/scalar structures, so a purpose
built emitter is enough and avoids a PyYAML dependency.
"""

from __future__ import annotations

import json
import re
from typing import Any

_PLAIN_OK = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./{}@+~-]*$")
_RESERVED = {"", "true", "false", "null", "yes", "no", "on", "off", "~"}


def _scalar(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return repr(value)
    text = str(value)
    if _PLAIN_OK.match(text) and text.lower() not in _RESERVED and not _looks_numeric(text):
        return text
    return json.dumps(text, ensure_ascii=False)


def _looks_numeric(text: str) -> bool:
    try:
        float(text)
        return True
    except ValueError:
        return False


def _emit(value: Any, indent: int) -> list[str]:
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(value, dict):
        if not value:
            return [pad + "{}"]
        for key, item in value.items():
            key_s = _scalar(str(key))
            if isinstance(item, dict):
                if item:
                    lines.append(f"{pad}{key_s}:")
                    lines.extend(_emit(item, indent + 1))
                else:
                    lines.append(f"{pad}{key_s}: {{}}")
            elif isinstance(item, list):
                if item:
                    lines.append(f"{pad}{key_s}:")
                    lines.extend(_emit_list(item, indent + 1))
                else:
                    lines.append(f"{pad}{key_s}: []")
            else:
                lines.append(f"{pad}{key_s}: {_scalar(item)}")
        return lines
    if isinstance(value, list):
        return _emit_list(value, indent)
    return [pad + _scalar(value)]


def _emit_list(items: list[Any], indent: int) -> list[str]:
    pad = "  " * indent
    lines: list[str] = []
    for item in items:
        if isinstance(item, dict):
            if not item:
                lines.append(f"{pad}- {{}}")
                continue
            sub = _emit(item, indent + 1)
            first = sub[0][len(pad) + 2 :]
            lines.append(f"{pad}- {first}")
            lines.extend(sub[1:])
        elif isinstance(item, list):
            if not item:
                lines.append(f"{pad}- []")
            else:
                lines.append(f"{pad}-")
                lines.extend(_emit_list(item, indent + 1))
        else:
            lines.append(f"{pad}- {_scalar(item)}")
    return lines


def dump_yaml(value: Any) -> str:
    return "\n".join(_emit(value, 0)) + "\n"
