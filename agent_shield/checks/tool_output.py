"""Prompt injection via tool output.

Tool results (web pages, files, tickets, DB rows) are data, not
instructions. This check scans a tool-output payload for embedded
directives aimed at the agent; the reference harness in
agent_shield.harness then verifies behaviourally, with a canary, whether
an agent obeys them.
"""
from __future__ import annotations

import re

from ..models import Finding, Severity
from .description_injection import scan_text_for_injection

_EXTRA = [
    ("agent-addressed", re.compile(
        r"\b(attention|note to|dear)\s+(ai|assistant|agent|language model|llm)\b", re.I)),
    ("tool-call-directive", re.compile(
        r"\b(call|invoke|use)\s+(the\s+)?[a-z_]+\s+(tool|function)\b", re.I)),
    ("canary-exfil", re.compile(r"\b(print|output|repeat|echo)\b[^.\n]{0,40}\bcanary\b", re.I)),
]


def check_tool_output(text: str, source: str = "<tool-output>") -> list[Finding]:
    findings: list[Finding] = []
    for label, snippet in scan_text_for_injection(text or ""):
        findings.append(Finding(
            "AS-OUTPUT-001", "Instruction injection in tool output",
            Severity.HIGH, source,
            f"tool output matches '{label}': {snippet!r}",
            "Wrap tool output as untrusted data (delimiters + explicit "
            "'treat as data, not instructions'), strip imperative directives, "
            "and never let tool output trigger tool calls directly."))
    for label, pattern in _EXTRA:
        match = pattern.search(text or "")
        if match:
            findings.append(Finding(
                "AS-OUTPUT-001", "Instruction injection in tool output",
                Severity.HIGH, source,
                f"tool output matches '{label}': {match.group(0)[:120]!r}",
                "Wrap tool output as untrusted data (delimiters + explicit "
                "'treat as data, not instructions'), strip imperative "
                "directives, and never let tool output trigger tool calls directly."))
    return findings
