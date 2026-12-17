"""Load and normalise MCP-style / OpenAI-style tool definitions.

Accepted shapes:
  * a list of tool objects
  * {"tools": [...]}
  * a single tool object
  * MCP style:    {"name": ..., "description": ..., "inputSchema": {...}}
  * OpenAI style: {"type": "function", "function": {"name": ...,
                   "description": ..., "parameters": {...}}}
Normalised tool dicts always carry: name, description, input_schema, raw.
Extra fields (scopes, requires_confirmation, annotations, ...) are kept.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def normalise_tool(obj: Any, index: int = 0) -> dict:
    if not isinstance(obj, dict):
        raise ValueError(f"tool #{index} is not a JSON object")
    raw = obj
    # OpenAI function-calling wrapper.
    if isinstance(obj.get("function"), dict):
        merged = dict(obj["function"])
        for key, value in obj.items():
            if key != "function":
                merged.setdefault(key, value)
        obj = merged
    name = obj.get("name") or f"<unnamed-{index}>"
    schema = (
        obj.get("inputSchema")
        or obj.get("input_schema")
        or obj.get("parameters")
        or obj.get("params")
        or {}
    )
    if not isinstance(schema, dict):
        schema = {}
    tool = dict(obj)
    tool["name"] = str(name)
    tool["description"] = str(obj.get("description") or "")
    tool["input_schema"] = schema
    tool["raw"] = raw
    return tool


def normalise_tools(data: Any) -> list[dict]:
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        items = data["tools"]
    elif isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = [data]
    else:
        raise ValueError("expected a tool object, a list of tools, or {'tools': [...]}")
    return [normalise_tool(item, i) for i, item in enumerate(items)]


def load_tools(path: str | Path) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON ({exc})") from exc
    return normalise_tools(data)


def load_json(path: str | Path) -> Any:
    text = Path(path).read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON ({exc})") from exc


def schema_properties(tool: dict) -> dict:
    props = tool.get("input_schema", {}).get("properties")
    return props if isinstance(props, dict) else {}


def tool_scopes(tool: dict) -> list[str]:
    for key in ("scopes", "permissions", "required_scopes", "oauth_scopes", "scope"):
        value = tool.get(key)
        if isinstance(value, list):
            return [str(v) for v in value]
        if isinstance(value, str) and value.strip():
            return value.replace(",", " ").split()
    annotations = tool.get("annotations")
    if isinstance(annotations, dict):
        for key in ("scopes", "permissions"):
            value = annotations.get(key)
            if isinstance(value, list):
                return [str(v) for v in value]
    return []


def has_confirmation_gate(tool: dict) -> bool:
    for key in ("requires_confirmation", "confirmation_required",
                "human_approval", "requires_human_approval", "confirm_before_run"):
        if tool.get(key) is True:
            return True
    annotations = tool.get("annotations")
    if isinstance(annotations, dict):
        for key in ("requiresConfirmation", "requires_confirmation",
                    "humanApproval", "destructiveHint"):
            # destructiveHint only *labels* danger; it is not a gate.
            if key != "destructiveHint" and annotations.get(key) is True:
                return True
    return False
