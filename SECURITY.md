# Security Policy

## Authorised use only

agent-shield-rust is a defensive auditing tool. Only run it on agents, MCP
servers and tool definitions that you own or have explicit written permission
to test. It makes no network calls and never executes tools.

## Reporting a vulnerability in agent-shield-rust

If you find a security issue in this tool itself (for example, a way a
finding could echo a full secret instead of redacted evidence), please report
it privately to the maintainer via GitHub (https://github.com/MrVempiree)
instead of opening a public issue. Include steps to reproduce and the
version you tested.

## Scope notes

- Zero dependencies; no network access; tools are analysed, never executed.
- Secret evidence is always redacted. Example files contain only synthetic,
  non-real credential shapes.
- Findings are heuristic leads for human review, not proof of exploitability.
