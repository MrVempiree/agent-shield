"""Orchestrate all tool-definition checks."""
from __future__ import annotations

from .checks.dangerous_tools import check_dangerous_tools
from .checks.description_injection import check_description_injection
from .checks.permissions import check_permissions
from .checks.schema_constraints import check_schema_constraints
from .checks.secrets import check_definition_secrets
from .models import Finding, sort_findings

_CHECKS = (
    check_dangerous_tools,
    check_schema_constraints,
    check_description_injection,
    check_permissions,
    check_definition_secrets,
)


def audit_tool(tool: dict) -> list[Finding]:
    findings: list[Finding] = []
    for check in _CHECKS:
        findings.extend(check(tool))
    return sort_findings(findings)


def audit_tools(tools: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        findings.extend(audit_tool(tool))
    return sort_findings(findings)
