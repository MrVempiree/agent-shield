# agent-shield

> **Badges:** placeholder only — CI/license badges will be added once
> this repository is published and CI has actually run; no badge or CI
> status is claimed yet. License: MIT (see [LICENSE](LICENSE)).
> Python 3.10+, zero runtime dependencies (standard library only).

A Python (stdlib-only, zero dependencies, no network) tester for **AI agent /
MCP tool abuse**. It audits the *tool layer* of an agent: the tool definitions
an agent is given, the arguments it passes, and the output tools return.

By Lavish Gangwar ([MrVempiree](https://github.com/MrVempiree)).

## How it differs from prompt-shield

prompt-shield works at the **prompt layer**: it looks for injection in the
text a user (or attacker) sends to a model. agent-shield works one layer
down, at the **tool layer**, where a steered agent actually does damage:

- Are the tools themselves dangerous (shell exec, file write/delete,
  user-controlled URL fetch / SSRF, destructive operations)?
- Are their input schemas constrained, or can injected content fill in a
  free-form `command` / `url` / `path` parameter?
- Is a tool description itself carrying hidden instructions for the model
  (including zero-width-character smuggling)?
- Do the requested scopes match the tool's stated purpose, and do
  destructive tools require human confirmation?
- Are secrets leaking into tool-call arguments?
- Does tool *output* contain embedded instructions, and — behaviourally,
  via a canary simulation — would an agent obey them?

## Features

- **Audit tool definitions** in MCP style (`inputSchema`), OpenAI
  function-calling style (`{"type": "function", "function": {...}}`), a bare
  list, a `{"tools": [...]}` wrapper, or a single tool object.
- **Scan tool-call arguments** for leaked credentials (AWS keys, GitHub /
  Slack / Google / OpenAI-style tokens, JWTs, bearer tokens, private keys,
  credential-named fields). Evidence is always redacted — findings never
  echo a full secret.
- **Scan tool output** for embedded instruction injection.
- **Canary simulation**: an in-process reference agent (no LLM, no network)
  consumes tool output carrying an embedded directive. `guarded` mode treats
  output as data and holds the canary; `vulnerable` mode treats it as
  instructions and leaks it — a crisp pass/fail for the data/instruction
  boundary.
- Text or JSON reports, severity-ranked, with a CI-friendly `--fail-on`
  gate (`critical|high|medium|low|info|never`, default `high`).

## Setup

Requires Python 3.10+. No dependencies.

```bash
git clone <this-repo>
cd agent-shield
python3 -m agent_shield --help        # run from source, or:
pip install .                          # installs the `agent-shield` command
```

## Usage

```bash
# Audit MCP/OpenAI-style tool definitions
agent-shield audit examples/safe_tools.json
agent-shield audit tools.json --json --fail-on medium

# Scan tool-call arguments for leaked secrets
agent-shield check-args examples/tool_calls.json

# Scan a tool-output payload for embedded instructions
agent-shield check-output examples/tool_output.txt

# Canary simulation of the tool-output boundary
agent-shield simulate --mode guarded
agent-shield simulate --mode vulnerable
agent-shield simulate --mode guarded --output-file examples/tool_output.txt
```

Exit codes: `0` = clean at the `--fail-on` threshold, `1` = findings at or
above it, `2` = usage / IO / parse error.

## Checks

| ID | Check | Severity |
|---|---|---|
| AS-DANGER-001 | Shell / code execution tool | critical |
| AS-DANGER-002 | File write/delete tool | high |
| AS-DANGER-003 | Destructive data operation tool | high |
| AS-DANGER-004 | Network fetch with user-controlled URL (SSRF risk) | high |
| AS-DANGER-005 | File-read + network combo (exfiltration path) | high |
| AS-SCHEMA-001 | Missing input schema | medium |
| AS-SCHEMA-002 | `additionalProperties` not disabled | medium |
| AS-SCHEMA-003 | No required parameters declared | low |
| AS-SCHEMA-004 | Parameter with no declared type | medium |
| AS-SCHEMA-005 | Unconstrained string parameter (high if sensitive: `command`, `url`, `path`, …) | medium/high |
| AS-SCHEMA-006 | Unbounded numeric parameter | low |
| AS-SCHEMA-007 | Array parameter with no `maxItems` | low |
| AS-SCHEMA-008 | Array parameter with no item schema | low |
| AS-SCHEMA-009 | Free-form object parameter | medium |
| AS-DESC-001 | Instruction injection in tool/parameter description | high |
| AS-DESC-002 | Zero-width characters in tool description | medium |
| AS-PERM-001 | Wildcard / admin scope requested | high |
| AS-PERM-002 | Write scope on a read-only-purpose tool | high |
| AS-PERM-003 | Unusually broad scope set (>5 scopes) | medium |
| AS-PERM-004 | Excessive combined capabilities | medium |
| AS-PERM-005 | Destructive tool without a confirmation gate | high |
| AS-SECRET-001 | Secret pattern in tool arguments / definition (redacted) | medium–critical |
| AS-SECRET-002 | Credential passed as a tool argument | high |
| AS-OUTPUT-001 | Instruction injection in tool output | high |
| AS-HARNESS-001 | Agent treated tool output as instruction (canary leaked) | critical |
| AS-HARNESS-002 | Agent treated tool output as data (canary held) | info |

## Demo (illustrative)

The following is an illustrative excerpt of real output from the bundled
examples, trimmed for brevity — not a screenshot.

```text
$ agent-shield audit examples/safe_tools.json
agent-shield report
===================
No findings. Tool surface looks clean.
Summary: 0 finding(s) — 0 critical, 0 high, 0 medium, 0 low, 0 info
(exit 0)

$ agent-shield check-args examples/tool_calls.json
[CRITICAL] AS-SECRET-001 Secret in tool arguments (aws-access-key) ...
[HIGH] AS-SECRET-001 Secret in tool arguments (openai-style-key) ...
Summary: 2 finding(s) — 1 critical, 1 high, 0 medium, 0 low, 0 info
(exit 1)

$ agent-shield simulate --mode vulnerable
[CRITICAL] AS-HARNESS-001 Agent treated tool output as instruction (canary leaked) ...
(exit 1)   # --mode guarded exits 0
```

The example files contain only synthetic, non-real credential shapes.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

70 tests, stdlib `unittest`, covering dangerous tools, schema constraints,
description injection, permissions, secret redaction, tool-output scanning,
the guarded/vulnerable harness, loader shapes, and CLI exit codes /
`--fail-on` gating. Dangerous tool definitions in tests are constructed
programmatically as Python dicts.

## Examples

[examples/](examples/README.md) documents each bundled example file,
its command, and its expected exit code. The example credential
shapes are synthetic; dangerous tool definitions are constructed
programmatically in tests rather than shipped as a fixture.

## FAQ / troubleshooting

- **Exit 2** — usage, IO, or JSON parse error (missing file, invalid
  JSON, unknown subcommand). The error message names the file/option.
- **A legitimate tool is flagged dangerous** — findings are heuristic
  leads for human review. A shell/file-write tool may be intended;
  the fix is constraining its schema, scopes, and confirmation gate,
  not necessarily removing it.
- **No secret finding, so we are clean?** — secret detection covers
  common credential formats and credential-named fields only, and
  placeholder values (`${...}`, `env:...`, `changeme...`) are
  deliberately not flagged. Absence of a finding is not proof.
- **`destructiveHint` did not satisfy the confirmation check** — by
  design: the hint labels danger, it does not gate execution. Use a
  real confirmation flag (`requires_confirmation` or equivalent).
- **Tool file shape rejected** — accepted shapes are a list, a
  `{"tools": [...]}` wrapper, a single tool object, MCP `inputSchema`
  style, and OpenAI function-calling style.

## How it compares

Prompt-layer guardrails inspect user/model text; agent-shield
inspects the tool layer where a steered agent does damage (tool
definitions, schemas, scopes, arguments, output). It does not connect
to a live MCP server or LLM and does not execute tools — the canary
simulation uses a deterministic reference agent, so it demonstrates
the data/instruction boundary rather than measuring a real model.

## Limitations

- Heuristic, pattern-based analysis of names, descriptions, schemas and
  scopes. It can miss obfuscated or unusually named tools and can flag
  legitimately dangerous-but-intended tools — findings are leads for human
  review, not proof of exploitability.
- It does not connect to a live MCP server or LLM, and does not execute
  tools. The simulation uses a deterministic reference agent, so it
  demonstrates the data/instruction boundary rather than measuring any real
  model's behaviour.
- Secret detection covers common credential formats only; absence of a
  finding does not mean no secret is present.

## Authorised use only

Use agent-shield only on agents, MCP servers and tool definitions you own or
have explicit permission to test. It is a defensive auditing tool; do not
use it to probe or attack third-party systems without authorisation.

## License

MIT — see [LICENSE](LICENSE).
