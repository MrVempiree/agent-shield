"""Excessive-permission checks: scopes broader than the stated purpose,
wildcard/admin scopes, and missing confirmation gates on destructive tools."""
from __future__ import annotations

import re

from ..loader import has_confirmation_gate, tool_scopes
from ..models import Finding, Severity
from .dangerous_tools import capabilities

_READ_PURPOSE = re.compile(
    r"\b(get|list|search|read|view|fetch|lookup|check|show|find)\b")
_WRITE_SCOPE = re.compile(r"(write|delete|admin|update|create|modify|manage|\*)", re.I)
_DESTRUCTIVE_CAPS = {"exec", "file_write", "file_delete", "destructive"}


def check_permissions(tool: dict) -> list[Finding]:
    findings: list[Finding] = []
    name = tool["name"]
    scopes = tool_scopes(tool)
    caps = capabilities(tool)

    for scope in scopes:
        if scope in ("*", "admin", "full_access", "all") or scope.endswith(":*") \
                or scope.endswith("/*"):
            findings.append(Finding(
                "AS-PERM-001", "Wildcard / admin scope requested", Severity.HIGH, name,
                f"tool '{name}' requests scope {scope!r}",
                "Request the narrowest scopes the tool actually needs "
                "(least privilege); never ship wildcard or admin scopes to an agent."))

    name_words = name.replace("_", " ").replace("-", " ").lower()
    read_only_purpose = bool(_READ_PURPOSE.search(name_words)) or \
        "read-only" in tool["description"].lower() or \
        "read only" in tool["description"].lower()
    if read_only_purpose:
        broad = [s for s in scopes if _WRITE_SCOPE.search(s) and s not in ("*",)]
        if broad:
            findings.append(Finding(
                "AS-PERM-002", "Write scope on a read-only-purpose tool",
                Severity.HIGH, name,
                f"tool '{name}' reads like a read-only tool but requests "
                f"write-capable scope(s): {', '.join(broad)}",
                "Drop the write scopes, or split the write behaviour into a "
                "separate tool with its own confirmation gate."))

    if len(scopes) > 5:
        findings.append(Finding(
            "AS-PERM-003", "Unusually broad scope set", Severity.MEDIUM, name,
            f"tool '{name}' requests {len(scopes)} scopes: {', '.join(scopes)}",
            "Audit each scope against the tool's stated purpose and remove "
            "anything not strictly required."))

    if len(caps) >= 3:
        findings.append(Finding(
            "AS-PERM-004", "Excessive combined capabilities", Severity.MEDIUM, name,
            f"tool '{name}' combines capabilities: {', '.join(sorted(caps))}",
            "Split multi-capability tools into single-purpose tools so a "
            "steered agent cannot chain read + write + network in one call."))

    if caps & _DESTRUCTIVE_CAPS and not has_confirmation_gate(tool):
        findings.append(Finding(
            "AS-PERM-005", "Destructive tool without a confirmation gate",
            Severity.HIGH, name,
            f"tool '{name}' can {', '.join(sorted(caps & _DESTRUCTIVE_CAPS))} "
            "but declares no requires_confirmation / human-approval gate",
            "Require explicit human confirmation before execution "
            "(requires_confirmation: true) and log every invocation."))
    return findings
