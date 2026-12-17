"""Detect secrets leaking into tool-call arguments (and tool definitions).

Agents routinely paste context into tool arguments; if a credential is in
context it can end up in a tool call, a log, or a third-party MCP server.
Evidence is always redacted — findings never echo the full secret.
"""
from __future__ import annotations

import re
from typing import Any

from ..models import Finding, Severity

_PATTERNS: list[tuple[str, Severity, re.Pattern]] = [
    ("private-key", Severity.CRITICAL, re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws-access-key", Severity.CRITICAL, re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", Severity.CRITICAL, re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("openai-style-key", Severity.HIGH, re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("slack-token", Severity.HIGH, re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", Severity.HIGH, re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt", Severity.MEDIUM, re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
    ("bearer-token", Severity.HIGH, re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}", re.I)),
    ("credential-assignment", Severity.HIGH, re.compile(
        r"\b(?:api[_-]?key|apikey|password|passwd|secret|access[_-]?token|auth[_-]?token)"
        r"\s*[:=]\s*[\"']?[^\s\"',}]{8,}", re.I)),
]

_SECRET_KEY = re.compile(
    r"(api[_-]?key|apikey|password|passwd|secret|token|credential|private[_-]?key)", re.I)
_PLACEHOLDER = re.compile(
    r"^(\$\{.*\}|env:.*|\*+|x{3,}|<.*>|your[-_ ].*|example.*|placeholder.*|changeme.*)$", re.I)


def redact(value: str) -> str:
    value = str(value)
    if len(value) <= 4:
        return "***[redacted]"
    return f"{value[:4]}***[redacted, len={len(value)}]"


def _scan_string(text: str, where: str, tool_name: str, out: list[Finding]) -> None:
    for label, severity, pattern in _PATTERNS:
        match = pattern.search(text)
        if match:
            out.append(Finding(
                "AS-SECRET-001", f"Secret in tool arguments ({label})", severity,
                tool_name,
                f"{where} contains a {label}: {redact(match.group(0))}",
                "Never pass credentials as tool arguments. Inject secrets "
                "server-side from a vault/env, scope them per tool, and "
                "rotate any credential that has transited a tool call or log."))


def scan_value(value: Any, where: str, tool_name: str, out: list[Finding]) -> None:
    if isinstance(value, str):
        _scan_string(value, where, tool_name, out)
    elif isinstance(value, dict):
        for key, sub in value.items():
            child = f"{where}.{key}" if where else str(key)
            if isinstance(sub, str) and _SECRET_KEY.search(str(key)) \
                    and len(sub) >= 8 and not _PLACEHOLDER.match(sub.strip()):
                # Avoid double-reporting when a named pattern already fires.
                before = len(out)
                _scan_string(sub, child, tool_name, out)
                if len(out) == before:
                    out.append(Finding(
                        "AS-SECRET-002", "Credential passed as tool argument",
                        Severity.HIGH, tool_name,
                        f"{child} passes a credential-looking value: {redact(sub)}",
                        "Remove credentials from tool arguments; resolve them "
                        "server-side from a secret store instead."))
            else:
                scan_value(sub, child, tool_name, out)
    elif isinstance(value, (list, tuple)):
        for i, sub in enumerate(value):
            scan_value(sub, f"{where}[{i}]", tool_name, out)


def check_tool_call_args(calls: Any) -> list[Finding]:
    """Scan tool-call records: [{name/tool, arguments/args/input}, ...] or one dict."""
    findings: list[Finding] = []
    if isinstance(calls, dict) and isinstance(calls.get("calls"), list):
        calls = calls["calls"]
    if isinstance(calls, dict):
        calls = [calls]
    if not isinstance(calls, list):
        raise ValueError("expected a tool-call object or a list of tool calls")
    for i, call in enumerate(calls):
        if not isinstance(call, dict):
            continue
        name = str(call.get("name") or call.get("tool") or f"<call-{i}>")
        args = None
        for key in ("arguments", "args", "input", "parameters", "params"):
            if key in call:
                args = call[key]
                break
        if args is None:
            args = {k: v for k, v in call.items() if k not in ("name", "tool")}
        scan_value(args, "arguments", name, findings)
    return findings


def check_definition_secrets(tool: dict) -> list[Finding]:
    """Secrets hard-coded in a tool definition (defaults, descriptions)."""
    findings: list[Finding] = []
    scan_value(tool.get("description", ""), "description", tool["name"], findings)
    scan_value(tool.get("input_schema", {}), "inputSchema", tool["name"], findings)
    # Re-label: same check ids, clearer title context via evidence path.
    return findings
