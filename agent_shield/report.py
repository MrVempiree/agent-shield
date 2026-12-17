"""Terminal and JSON reporting."""
from __future__ import annotations

import json

from . import __version__
from .models import Finding, Severity, sort_findings, summary


def render_text(findings: list[Finding], heading: str = "agent-shield report") -> str:
    findings = sort_findings(findings)
    lines = [heading, "=" * len(heading)]
    if not findings:
        lines.append("No findings. Tool surface looks clean.")
    for finding in findings:
        lines.append(
            f"[{finding.severity.value.upper()}] {finding.check_id} "
            f"{finding.title} (tool: {finding.tool})")
        lines.append(f"  Evidence: {finding.evidence}")
        lines.append(f"  Fix: {finding.fix}")
    counts = summary(findings)
    lines.append("-" * len(heading))
    lines.append(
        "Summary: {total} finding(s) — {critical} critical, {high} high, "
        "{medium} medium, {low} low, {info} info".format(**counts))
    return "\n".join(lines)


def render_json(findings: list[Finding], target: str = "") -> str:
    findings = sort_findings(findings)
    payload = {
        "tool": "agent-shield",
        "version": __version__,
        "target": target,
        "summary": summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def exit_code(findings: list[Finding], fail_on: str) -> int:
    """1 if any finding is at/above the --fail-on threshold, else 0."""
    if fail_on == "never":
        return 0
    threshold = Severity.parse(fail_on)
    return 1 if any(f.severity.rank >= threshold.rank for f in findings) else 0
