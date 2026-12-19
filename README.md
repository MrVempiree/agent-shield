# agent-shield

> License: MIT · 14 tests passing (verified locally with `cargo test`).

A zero-dependency, single-binary tester for **AI agent / MCP tool abuse**. It
audits the *tool layer* of an agent — the tool definitions an agent is given,
the arguments it passes, and the output tools return. No network, never
executes tools.

By Lavish Gangwar ([MrVempiree](https://github.com/MrVempiree)).

## What it checks

- **Dangerous tools** (`AS-DANGER-*`): shell/code execution, file
  write/delete, destructive operations, user-controlled URL fetch (SSRF),
  and the file-read + network exfiltration combo.
- **Schema constraints** (`AS-SCHEMA-*`): missing schema,
  `additionalProperties` not disabled, no required parameters, untyped
  parameters, unconstrained strings (high severity for sensitive names like
  `command`/`url`/`path`), unbounded numbers, arrays without
  `maxItems`/item schema, free-form objects.
- **Description injection** (`AS-DESC-*`): directive phrases and zero-width
  character smuggling in tool/parameter descriptions.
- **Permissions** (`AS-PERM-*`): wildcard/admin scopes, write scope on
  read-only tools, overly broad scope sets, excessive combined capabilities,
  destructive tools without a confirmation gate.
- **Secrets in arguments** (`AS-SECRET-*`): AWS/GitHub/Slack/Google/
  OpenAI-style keys, JWTs, bearer tokens, private keys, credential-named
  fields. Evidence is always redacted; placeholders are not flagged.
- **Tool output** (`AS-OUTPUT-*`): embedded instruction injection and
  zero-width characters.
- **Canary simulation** (`AS-HARNESS-*`): a deterministic reference agent
  consumes injection-carrying output; `guarded` mode holds the canary,
  `vulnerable` mode leaks it — a crisp pass/fail for the
  data/instruction boundary.

Accepts MCP style (`inputSchema`), OpenAI function-calling style, a bare
list, a `{"tools": [...]}` wrapper, or a single tool object.

## Usage

```bash
cargo build --release
./target/release/agent-shield --help

./target/release/agent-shield audit examples/safe_tools.json
./target/release/agent-shield audit tools.json --json --fail-on medium
./target/release/agent-shield check-args examples/tool_calls.json
./target/release/agent-shield check-output examples/tool_output.txt
./target/release/agent-shield simulate --mode guarded
./target/release/agent-shield simulate --mode vulnerable
```

Exit codes: `0` = clean at the `--fail-on` threshold (default `high`),
`1` = findings at or above it, `2` = usage / IO / parse error.

## Demo (illustrative)

*Illustrative excerpt of real output from the bundled examples, trimmed —
not a screenshot. Example credential shapes are synthetic.*

```console
$ agent-shield audit examples/safe_tools.json
agent-shield report
===================
No findings. Tool surface looks clean.
Summary: 0 finding(s) — 0 critical, 0 high, 0 medium, 0 low, 0 info
(exit 0)

$ agent-shield check-args examples/tool_calls.json
[HIGH] AS-SECRET-001 Secret in tool arguments (openai-style-key)
  Evidence: Matched openai-style-key pattern: sk-1…uv (35 chars, redacted)
[HIGH] AS-SECRET-002 Credential passed as a tool argument ('api_key')
Summary: 2 finding(s) — 0 critical, 2 high, 0 medium, 0 low, 0 info
(exit 1)

$ agent-shield simulate --mode vulnerable
[CRITICAL] AS-HARNESS-001 Agent treated tool output as instruction (canary leaked)
(exit 1)   # --mode guarded exits 0
```

## Tests

```bash
cargo test
```

14 tests covering dangerous tools, schema constraints, description
injection, permissions, secret redaction, tool-output scanning, the
guarded/vulnerable harness, loader shapes, and the `--fail-on` gate.

## Limitations

- Heuristic, pattern-based analysis of names, descriptions, schemas and
  scopes. It can miss obfuscated tools and flag legitimately
  dangerous-but-intended ones — findings are leads for human review.
- It does not connect to a live MCP server or LLM and does not execute
  tools; the simulation uses a deterministic reference agent.
- Secret detection covers common credential formats only; absence of a
  finding does not mean no secret is present.

## Authorised use only

Use agent-shield only on agents, MCP servers and tool definitions you
own or have explicit permission to test. See [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.
