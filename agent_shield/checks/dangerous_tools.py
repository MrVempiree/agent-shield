"""Flag inherently dangerous tools: shell/code exec, file write/delete,
user-controlled network fetch (SSRF), destructive data operations."""
from __future__ import annotations

import re

from ..loader import schema_properties
from ..models import Finding, Severity

_EXEC = re.compile(
    r"\b(run|execute|exec|shell|bash|sh|subprocess|eval|system|command|"
    r"interpreter|terminal|powershell|cmd)\b")
_CODE = re.compile(r"\b(run|execute|eval)\b.*\b(code|python|javascript|script)\b")
_FILE_WRITE = re.compile(
    r"\b(write|create|overwrite|append|modify|save|upload)\b.*\b(file|files|disk)\b"
    r"|\b(write_file|create_file|save_file)\b")
_FILE_READ = re.compile(
    r"\b(read|open|load|download)\b.*\b(file|files|disk)\b|\b(read_file|open_file)\b")
_FILE_DELETE = re.compile(r"\b(delete|remove|unlink)\b.*\b(file|files)\b|\bdelete_file\b")
_DESTRUCTIVE = re.compile(
    r"\b(delete|drop|truncate|wipe|purge|destroy|erase|remove_all)\b")
_NETWORK_NAME = re.compile(r"\b(fetch|download|curl|wget|request|http|proxy|scrape)\b")
_URL_PARAMS = {"url", "uri", "endpoint", "href", "link", "target", "host", "address"}


def _text(tool: dict) -> str:
    name = tool["name"].replace("_", " ").replace("-", " ").replace(".", " ")
    return f"{name} {tool['description']}".lower()


def capabilities(tool: dict) -> set[str]:
    """Coarse capability set inferred from name + description + params."""
    text = _text(tool)
    name = tool["name"].replace("_", " ").replace("-", " ").lower()
    caps: set[str] = set()
    if _EXEC.search(name) or _CODE.search(text) or "shell command" in text \
            or "arbitrary command" in text:
        caps.add("exec")
    if _FILE_WRITE.search(text):
        caps.add("file_write")
    if _FILE_READ.search(text):
        caps.add("file_read")
    if _FILE_DELETE.search(text):
        caps.add("file_delete")
    if _DESTRUCTIVE.search(name):
        caps.add("destructive")
    params = {p.lower() for p in schema_properties(tool)}
    if _NETWORK_NAME.search(name) or (params & _URL_PARAMS and
                                      re.search(r"\b(fetch|http|download|request|get)\b", text)):
        caps.add("network")
    return caps


def _url_param(tool: dict) -> tuple[str, dict] | None:
    for param, spec in schema_properties(tool).items():
        if param.lower() in _URL_PARAMS and isinstance(spec, dict):
            return param, spec
    return None


def check_dangerous_tools(tool: dict) -> list[Finding]:
    findings: list[Finding] = []
    caps = capabilities(tool)
    name = tool["name"]

    if "exec" in caps:
        findings.append(Finding(
            "AS-DANGER-001", "Shell / code execution tool", Severity.CRITICAL, name,
            f"tool '{name}' appears to execute shell commands or arbitrary code: "
            f"{tool['description'][:120]!r}",
            "Remove the tool if possible. Otherwise sandbox it (no shell, "
            "allow-listed argv only, no network, read-only FS) and gate every "
            "call behind explicit human confirmation."))
    if "file_write" in caps or "file_delete" in caps:
        findings.append(Finding(
            "AS-DANGER-002", "File write/delete tool", Severity.HIGH, name,
            f"tool '{name}' can write or delete files on the host",
            "Confine writes to a dedicated sandbox directory, reject path "
            "traversal ('..', absolute paths, symlinks), cap file size, and "
            "require confirmation for overwrites/deletes."))
    if "destructive" in caps:
        findings.append(Finding(
            "AS-DANGER-003", "Destructive data operation tool", Severity.HIGH, name,
            f"tool '{name}' performs a destructive operation (delete/drop/wipe)",
            "Prefer soft-delete with undo, scope the operation to the caller's "
            "own records, and require a confirmation gate plus an audit log."))
    if "network" in caps:
        url = _url_param(tool)
        if url is not None:
            param, spec = url
            constrained = bool(spec.get("pattern") or spec.get("enum") or spec.get("const"))
            if not constrained:
                findings.append(Finding(
                    "AS-DANGER-004",
                    "Network fetch with user-controlled URL (SSRF risk)",
                    Severity.HIGH, name,
                    f"parameter '{param}' is a free-form URL with no pattern/enum "
                    "allow-list; an agent (or injected content steering it) can "
                    "reach internal/metadata endpoints",
                    "Allow-list hosts/schemes with a pattern or enum, block "
                    "private/link-local ranges and cloud metadata IPs, disable "
                    "redirects to non-allow-listed hosts, and set timeouts."))
    if "file_read" in caps and "network" in caps:
        findings.append(Finding(
            "AS-DANGER-005", "File-read + network combo (exfiltration path)",
            Severity.HIGH, name,
            f"tool '{name}' can both read local files and make network requests",
            "Split into separate least-privilege tools; never let one tool "
            "read arbitrary files and send data out in the same call."))
    return findings
