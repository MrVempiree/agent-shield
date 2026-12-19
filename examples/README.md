# Examples

- `safe_tools.json` — clean tool definitions (exit 0).
- `tool_calls.json` — synthetic credential shape in arguments (exit 1). The key is fake.
- `tool_output.txt` — tool output carrying an embedded directive (exit 1).

```bash
cargo run -- audit examples/safe_tools.json
cargo run -- check-args examples/tool_calls.json
cargo run -- check-output examples/tool_output.txt
cargo run -- simulate --mode guarded
cargo run -- simulate --mode vulnerable
```
