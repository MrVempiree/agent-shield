# Security Policy

## Supported versions

Only the latest release on the default branch is supported with security
fixes.

## Reporting a vulnerability

If you find a security issue in agent-shield itself (for example, a way for
crafted tool definitions or tool output to crash the scanner, leak a secret
into a report, or bypass a check), please report it privately to the
maintainer, Lavish Gangwar, via GitHub
([MrVempiree](https://github.com/MrVempiree)) — for example through a private
security advisory on the repository, if enabled — rather than opening a
public issue with exploit details.

Please include: a description of the issue, the input that triggers it
(redact any real secrets), the version/commit tested, and the impact you
believe it has.

## Scope notes

- agent-shield is a defensive, offline auditing tool. It makes no network
  requests and never executes the tools it audits.
- Findings are heuristic leads, not proof of exploitability (see
  Limitations in the README).
- Only audit agents, MCP servers and tool definitions you own or have
  explicit permission to test.
