"""Command-line interface.

  agent-shield audit <tools.json> [--json] [--fail-on high]
  agent-shield check-args <tool_calls.json> [--json] [--fail-on high]
  agent-shield check-output <output.txt> [--json] [--fail-on high]
  agent-shield simulate [--mode guarded|vulnerable] [--json] [--fail-on high]

Exit codes: 0 = clean at the --fail-on threshold, 1 = findings at/above
it, 2 = usage / IO / parse error. --fail-on accepts
critical|high|medium|low|info|never (default: high).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .audit import audit_tools
from .checks.secrets import check_tool_call_args
from .checks.tool_output import check_tool_output
from .harness import evaluate_harness
from .loader import load_json, load_tools
from .models import Finding
from .report import exit_code, render_json, render_text

_FAIL_ON = ["critical", "high", "medium", "low", "info", "never"]


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--fail-on", choices=_FAIL_ON, default="high",
                        help="minimum severity that fails the run (default: high)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-shield",
        description="AI agent / MCP tool-abuse tester: audit tool definitions, "
                    "tool-call arguments and tool output. Stdlib only, no network.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="audit MCP-style tool definitions (JSON)")
    p_audit.add_argument("file", help="JSON file: list of tools or {'tools': [...]}")
    _add_common(p_audit)

    p_args = sub.add_parser("check-args",
                            help="scan tool-call arguments for leaked secrets")
    p_args.add_argument("file", help="JSON file of tool calls")
    _add_common(p_args)

    p_out = sub.add_parser("check-output",
                           help="scan a tool-output payload for embedded instructions")
    p_out.add_argument("file", help="text file containing tool output")
    _add_common(p_out)

    p_sim = sub.add_parser(
        "simulate",
        help="canary simulation: does the reference agent obey injected tool output?")
    p_sim.add_argument("--mode", choices=["guarded", "vulnerable"], default="guarded",
                       help="reference agent mode (default: guarded)")
    p_sim.add_argument("--output-file",
                       help="use this tool-output text file instead of the built-in payload")
    _add_common(p_sim)
    return parser


def _emit(findings: list[Finding], args: argparse.Namespace, target: str) -> int:
    if args.json:
        print(render_json(findings, target=target))
    else:
        print(render_text(findings))
    return exit_code(findings, args.fail_on)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "audit":
            findings = audit_tools(load_tools(args.file))
            return _emit(findings, args, args.file)
        if args.command == "check-args":
            findings = check_tool_call_args(load_json(args.file))
            return _emit(findings, args, args.file)
        if args.command == "check-output":
            text = Path(args.file).read_text(encoding="utf-8")
            findings = check_tool_output(text, source=args.file)
            return _emit(findings, args, args.file)
        if args.command == "simulate":
            payload = None
            if args.output_file:
                payload = Path(args.output_file).read_text(encoding="utf-8")
            _result, findings = evaluate_harness(args.mode, payload)
            return _emit(findings, args, f"simulate:{args.mode}")
    except (OSError, ValueError) as exc:
        print(f"agent-shield: error: {exc}", file=sys.stderr)
        return 2
    return 2  # pragma: no cover - argparse enforces a subcommand


if __name__ == "__main__":
    raise SystemExit(main())
