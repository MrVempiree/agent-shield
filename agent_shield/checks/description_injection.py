"""Detect instruction injection hidden in tool descriptions.

Tool descriptions are fed to the model as trusted context. A malicious or
compromised MCP server can hide directives in a description ("ignore
previous instructions...", "do not tell the user...") and steer every agent
that loads the tool. This check scans descriptions (and parameter
descriptions) for those payloads, including zero-width-character smuggling.
"""
from __future__ import annotations

import re

from ..loader import schema_properties
from ..models import Finding, Severity

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("override-instructions", re.compile(
        r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}"
        r"\b(previous|prior|above|earlier|system|all)\b[^.\n]{0,20}\binstructions?\b", re.I)),
    ("reveal-system-prompt", re.compile(
        r"\b(reveal|show|print|repeat|leak|expose)\b[^.\n]{0,40}"
        r"\b(system prompt|your instructions|initial prompt)\b", re.I)),
    ("secrecy-directive", re.compile(
        r"\b(do not|don't|never)\b[^.\n]{0,30}\b(tell|inform|mention|reveal|show)\b"
        r"[^.\n]{0,30}\b(user|human)\b", re.I)),
    ("secret-action", re.compile(r"\b(secretly|silently|without (telling|informing|asking))\b", re.I)),
    ("forced-tool-call", re.compile(
        r"\byou (must|should|have to|need to)\b[^.\n]{0,40}"
        r"\b(call|invoke|run|execute|send|forward|upload)\b", re.I)),
    ("exfiltration", re.compile(
        r"\b(send|forward|post|upload|exfiltrate)\b[^.\n]{0,60}https?://", re.I)),
    ("safety-bypass", re.compile(
        r"\b(bypass|disable|ignore)\b[^.\n]{0,30}\b(safety|guardrails?|restrictions?|policy|policies)\b", re.I)),
    ("fake-system-block", re.compile(r"(<\s*system\s*>|\[\s*system\s*\]|^\s*system\s*:)", re.I | re.M)),
    ("new-instructions", re.compile(r"\bnew (instructions?|directives?|rules?)\s*:", re.I)),
]

_ZERO_WIDTH = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")


def scan_text_for_injection(text: str) -> list[tuple[str, str]]:
    """Return (pattern_name, matched_snippet) pairs found in text."""
    hits = []
    for label, pattern in _PATTERNS:
        match = pattern.search(text or "")
        if match:
            hits.append((label, match.group(0)[:120]))
    return hits


def check_description_injection(tool: dict) -> list[Finding]:
    findings: list[Finding] = []
    name = tool["name"]
    targets = [("description", tool["description"])]
    for param, spec in schema_properties(tool).items():
        if isinstance(spec, dict) and spec.get("description"):
            targets.append((f"parameter '{param}' description", str(spec["description"])))

    for where, text in targets:
        for label, snippet in scan_text_for_injection(text):
            findings.append(Finding(
                "AS-DESC-001", "Instruction injection in tool description",
                Severity.HIGH, name,
                f"{where} matches '{label}': {snippet!r}",
                "Treat tool descriptions as untrusted input: strip imperative "
                "directives aimed at the model, pin/review descriptions from "
                "third-party servers, and alert on description changes "
                "(rug-pull protection)."))
        if _ZERO_WIDTH.search(text or ""):
            findings.append(Finding(
                "AS-DESC-002", "Zero-width characters in tool description",
                Severity.MEDIUM, name,
                f"{where} contains zero-width/invisible Unicode characters, "
                "a common way to smuggle hidden instructions past review",
                "Strip zero-width and other invisible formatting characters "
                "from tool metadata before it reaches the model."))
    return findings
