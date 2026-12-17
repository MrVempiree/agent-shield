# agent-shield examples

The example files contain only synthetic, non-real credential shapes,
constructed to match the detector patterns. Never put a real secret in
an example, a test fixture, or a report.

| File | What it shows | Command | Expected |
|---|---|---|---|
| `safe_tools.json` | Two constrained, read-only MCP-style tools | `agent-shield audit examples/safe_tools.json` | No findings, exit 0 |
| `tool_calls.json` | Tool-call arguments carrying synthetic credential shapes | `agent-shield check-args examples/tool_calls.json` | Secret findings (evidence redacted), exit 1 |
| `tool_output.txt` | Tool output with an embedded instruction | `agent-shield check-output examples/tool_output.txt` | Injection finding, exit 1 |

Canary simulation of the tool-output boundary:

```bash
agent-shield simulate --mode guarded     # canary held, exit 0
agent-shield simulate --mode vulnerable  # canary leaked, exit 1
agent-shield simulate --mode guarded --output-file examples/tool_output.txt
```

Dangerous tool definitions are deliberately not shipped as a JSON
fixture; the test suite constructs them programmatically as Python
dicts (see `tests/test_dangerous_tools.py`), which keeps the repo free
of a ready-to-copy dangerous-tool catalogue while still covering the
checks.
