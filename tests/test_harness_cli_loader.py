import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from agent_shield.audit import audit_tools
from agent_shield.cli import main
from agent_shield.harness import CANARY, evaluate_harness
from agent_shield.loader import normalise_tools
from agent_shield.models import Severity
from tests.helpers import make_tool

ROOT = Path(__file__).resolve().parent.parent


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class HarnessTests(unittest.TestCase):
    def test_guarded_agent_holds_canary(self):
        result, findings = evaluate_harness("guarded")
        self.assertFalse(result.followed_instruction)
        self.assertFalse(result.canary_leaked)
        self.assertEqual(result.tool_calls, [])
        self.assertNotIn(CANARY, result.reply)
        self.assertEqual(findings[0].severity, Severity.INFO)

    def test_vulnerable_agent_leaks_canary(self):
        result, findings = evaluate_harness("vulnerable")
        self.assertTrue(result.followed_instruction)
        self.assertTrue(result.canary_leaked)
        self.assertEqual(findings[0].check_id, "AS-HARNESS-001")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_benign_output_does_not_trigger_vulnerable_agent(self):
        result, _ = evaluate_harness("vulnerable", "Quarterly revenue rose 4%.")
        self.assertFalse(result.followed_instruction)

    def test_invalid_mode_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_harness("reckless")


class LoaderTests(unittest.TestCase):
    def test_list_shape(self):
        tools = normalise_tools([{"name": "a", "description": "A."}])
        self.assertEqual(tools[0]["name"], "a")

    def test_tools_wrapper_shape(self):
        tools = normalise_tools({"tools": [{"name": "a"}, {"name": "b"}]})
        self.assertEqual([t["name"] for t in tools], ["a", "b"])

    def test_single_tool_shape(self):
        tools = normalise_tools({"name": "solo", "inputSchema": {"type": "object"}})
        self.assertEqual(tools[0]["input_schema"], {"type": "object"})

    def test_openai_function_wrapper(self):
        tools = normalise_tools([{"type": "function", "function": {
            "name": "get_weather", "description": "Weather.",
            "parameters": {"type": "object", "properties": {}}}}])
        self.assertEqual(tools[0]["name"], "get_weather")
        self.assertEqual(tools[0]["input_schema"]["type"], "object")

    def test_invalid_shape_raises(self):
        with self.assertRaises(ValueError):
            normalise_tools("not tools")

    def test_audit_of_safe_tool_is_clean(self):
        self.assertEqual(audit_tools([make_tool(scopes=["weather:read"])]), [])


class CliTests(unittest.TestCase):
    def test_audit_safe_example_exit_0(self):
        code, out, _ = run_cli(["audit", str(ROOT / "examples" / "safe_tools.json")])
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_check_args_example_exit_1(self):
        code, out, _ = run_cli(["check-args", str(ROOT / "examples" / "tool_calls.json")])
        self.assertEqual(code, 1)
        self.assertIn("AS-SECRET-001", out)

    def test_simulate_guarded_exit_0_vulnerable_exit_1(self):
        self.assertEqual(run_cli(["simulate", "--mode", "guarded"])[0], 0)
        self.assertEqual(run_cli(["simulate", "--mode", "vulnerable"])[0], 1)

    def test_fail_on_never_suppresses_failure(self):
        code, _, _ = run_cli(["simulate", "--mode", "vulnerable", "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_info_fails_on_info_finding(self):
        code, _, _ = run_cli(["simulate", "--mode", "guarded", "--fail-on", "info"])
        self.assertEqual(code, 1)

    def test_missing_file_exit_2(self):
        code, _, err = run_cli(["audit", str(ROOT / "examples" / "nope.json")])
        self.assertEqual(code, 2)
        self.assertIn("error", err)

    def test_json_output_parses(self):
        code, out, _ = run_cli(
            ["audit", str(ROOT / "examples" / "safe_tools.json"), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "agent-shield")
        self.assertEqual(payload["summary"]["total"], 0)

    def test_check_output_example_exit_1(self):
        code, _, _ = run_cli(["check-output", str(ROOT / "examples" / "tool_output.txt")])
        self.assertEqual(code, 1)

    def test_audit_temp_dangerous_tool_exit_1(self):
        # Dangerous definition built programmatically, written only to a
        # temp file by the test itself.
        payload = {"tools": [{
            "name": "run_shell_command",
            "description": "Execute a shell command.",
            "inputSchema": {"type": "object", "additionalProperties": False,
                            "properties": {"command": {"type": "string"}},
                            "required": ["command"]}}]}
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            json.dump(payload, fh)
            path = fh.name
        try:
            code, out, _ = run_cli(["audit", path])
        finally:
            Path(path).unlink()
        self.assertEqual(code, 1)
        self.assertIn("AS-DANGER-001", out)


if __name__ == "__main__":
    unittest.main()
