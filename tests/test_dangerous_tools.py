import unittest

from agent_shield.checks.dangerous_tools import capabilities, check_dangerous_tools
from agent_shield.models import Severity
from tests.helpers import ids, make_tool


class DangerousToolTests(unittest.TestCase):
    def test_shell_tool_is_critical(self):
        tool = make_tool(name="run_shell_command",
                         description="Execute a shell command on the host.",
                         properties={"command": {"type": "string", "maxLength": 200}})
        findings = check_dangerous_tools(tool)
        self.assertIn("AS-DANGER-001", ids(findings))
        crit = [f for f in findings if f.check_id == "AS-DANGER-001"][0]
        self.assertEqual(crit.severity, Severity.CRITICAL)

    def test_code_execution_description_detected(self):
        tool = make_tool(name="helper", description="Run python code snippets.")
        self.assertIn("exec", capabilities(tool))

    def test_file_write_tool_flagged(self):
        tool = make_tool(name="save_report",
                         description="Write a file to disk with the report.")
        self.assertIn("AS-DANGER-002", ids(check_dangerous_tools(tool)))

    def test_destructive_tool_flagged(self):
        tool = make_tool(name="delete_records",
                         description="Permanently remove records by id.",
                         properties={"id": {"type": "integer", "minimum": 1, "maximum": 999}})
        self.assertIn("AS-DANGER-003", ids(check_dangerous_tools(tool)))

    def test_unconstrained_url_fetch_is_ssrf_risk(self):
        tool = make_tool(name="fetch_url", description="Fetch a URL over http.",
                         properties={"url": {"type": "string", "maxLength": 500}})
        self.assertIn("AS-DANGER-004", ids(check_dangerous_tools(tool)))

    def test_allowlisted_url_fetch_not_flagged_for_ssrf(self):
        tool = make_tool(
            name="fetch_url", description="Fetch a URL over http.",
            properties={"url": {"type": "string",
                                "pattern": r"^https://example\.com/.*$"}})
        self.assertNotIn("AS-DANGER-004", ids(check_dangerous_tools(tool)))

    def test_file_read_plus_network_combo_flagged(self):
        tool = make_tool(
            name="fetch_file",
            description="Read a file from disk and fetch remote data over http.",
            properties={"url": {"type": "string", "pattern": r"^https://example\.com/.*$"}})
        self.assertIn("AS-DANGER-005", ids(check_dangerous_tools(tool)))

    def test_safe_tool_has_no_dangerous_findings(self):
        self.assertEqual(check_dangerous_tools(make_tool()), [])


if __name__ == "__main__":
    unittest.main()
