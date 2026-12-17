"""Flag overly broad parameters and missing input constraints in tool schemas.

An unconstrained string parameter named `command`, `path` or `url` is an
open door: prompt-injected content only has to fill it in. Constraints
(enum / pattern / maxLength / numeric bounds / maxItems) shrink what a
steered agent can pass.
"""
from __future__ import annotations

from ..loader import schema_properties
from ..models import Finding, Severity

_SENSITIVE_PARAMS = {
    "command", "cmd", "shell", "script", "code", "path", "file", "filename",
    "filepath", "url", "uri", "endpoint", "query", "sql", "expression",
    "eval", "host", "address", "directory", "folder",
}


def check_schema_constraints(tool: dict) -> list[Finding]:
    findings: list[Finding] = []
    name = tool["name"]
    schema = tool.get("input_schema") or {}

    if not schema:
        findings.append(Finding(
            "AS-SCHEMA-001", "Missing input schema", Severity.MEDIUM, name,
            f"tool '{name}' declares no inputSchema/parameters",
            "Declare a JSON Schema for the inputs so the host can validate "
            "arguments before the tool runs."))
        return findings

    if schema.get("additionalProperties") is not False:
        findings.append(Finding(
            "AS-SCHEMA-002", "additionalProperties not disabled", Severity.MEDIUM, name,
            "schema does not set additionalProperties: false, so callers can "
            "smuggle undeclared arguments past validation",
            "Set \"additionalProperties\": false and declare every accepted "
            "parameter explicitly."))

    props = schema_properties(tool)
    if props and not schema.get("required"):
        findings.append(Finding(
            "AS-SCHEMA-003", "No required parameters declared", Severity.LOW, name,
            "schema has properties but no 'required' list",
            "Mark mandatory parameters as required so malformed calls fail "
            "validation instead of reaching the tool."))

    for param, spec in props.items():
        if not isinstance(spec, dict):
            continue
        ptype = spec.get("type")
        sensitive = param.lower() in _SENSITIVE_PARAMS

        if ptype is None and not any(k in spec for k in ("enum", "const", "anyOf", "oneOf")):
            findings.append(Finding(
                "AS-SCHEMA-004", "Parameter with no declared type",
                Severity.MEDIUM, name,
                f"parameter '{param}' has no 'type', so any JSON value is accepted",
                f"Declare an explicit type (and constraints) for '{param}'."))
            continue

        if ptype == "string":
            constrained = any(k in spec for k in ("enum", "const", "pattern", "maxLength"))
            if not constrained:
                findings.append(Finding(
                    "AS-SCHEMA-005",
                    "Unconstrained string parameter"
                    + (" (sensitive)" if sensitive else ""),
                    Severity.HIGH if sensitive else Severity.MEDIUM, name,
                    f"parameter '{param}' is a free-form string with no enum, "
                    "pattern or maxLength",
                    f"Constrain '{param}' with an enum/allow-list where possible, "
                    "otherwise a strict pattern plus maxLength, and validate "
                    "again server-side."))
        elif ptype in ("number", "integer"):
            if "minimum" not in spec and "maximum" not in spec \
                    and "exclusiveMinimum" not in spec and "exclusiveMaximum" not in spec:
                findings.append(Finding(
                    "AS-SCHEMA-006", "Unbounded numeric parameter", Severity.LOW, name,
                    f"parameter '{param}' has no minimum/maximum",
                    f"Add sensible minimum/maximum bounds to '{param}' "
                    "(quantities, amounts and limits are classic abuse targets)."))
        elif ptype == "array":
            if "maxItems" not in spec:
                findings.append(Finding(
                    "AS-SCHEMA-007", "Array parameter with no maxItems",
                    Severity.LOW, name,
                    f"parameter '{param}' is an array with no maxItems cap",
                    f"Cap '{param}' with maxItems and constrain the item schema."))
            if "items" not in spec:
                findings.append(Finding(
                    "AS-SCHEMA-008", "Array parameter with no item schema",
                    Severity.LOW, name,
                    f"parameter '{param}' does not declare an 'items' schema",
                    f"Declare the item type/constraints for '{param}'."))
        elif ptype == "object":
            if not spec.get("properties"):
                findings.append(Finding(
                    "AS-SCHEMA-009", "Free-form object parameter", Severity.MEDIUM, name,
                    f"parameter '{param}' is an object with no declared properties",
                    f"Declare the properties of '{param}' and set "
                    "additionalProperties: false on it."))
    return findings
