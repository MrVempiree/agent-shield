import unittest

from agent_shield.checks.schema_constraints import check_schema_constraints
from agent_shield.loader import normalise_tool
from agent_shield.models import Severity
from tests.helpers import ids, make_tool


class SchemaConstraintTests(unittest.TestCase):
    def test_missing_schema(self):
        tool = normalise_tool({"name": "mystery", "description": "Does things."})
        self.assertEqual(ids(check_schema_constraints(tool)), ["AS-SCHEMA-001"])

    def test_additional_properties_not_disabled(self):
        tool = make_tool()
        tool["input_schema"].pop("additionalProperties")
        self.assertIn("AS-SCHEMA-002", ids(check_schema_constraints(tool)))

    def test_no_required_parameters(self):
        tool = make_tool(required=[])
        self.assertIn("AS-SCHEMA-003", ids(check_schema_constraints(tool)))

    def test_parameter_without_type(self):
        tool = make_tool(properties={"city": {"description": "City"}})
        self.assertIn("AS-SCHEMA-004", ids(check_schema_constraints(tool)))

    def test_unconstrained_sensitive_string_is_high(self):
        tool = make_tool(properties={"url": {"type": "string"}})
        findings = [f for f in check_schema_constraints(tool)
                    if f.check_id == "AS-SCHEMA-005"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_unconstrained_plain_string_is_medium(self):
        tool = make_tool(properties={"nickname": {"type": "string"}})
        findings = [f for f in check_schema_constraints(tool)
                    if f.check_id == "AS-SCHEMA-005"]
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_constrained_string_is_clean(self):
        tool = make_tool(properties={
            "units": {"type": "string", "enum": ["celsius", "fahrenheit"]}})
        self.assertEqual(check_schema_constraints(tool), [])

    def test_unbounded_numeric(self):
        tool = make_tool(properties={"amount": {"type": "number"}})
        self.assertIn("AS-SCHEMA-006", ids(check_schema_constraints(tool)))

    def test_array_without_maxitems_or_items(self):
        tool = make_tool(properties={"tags": {"type": "array"}})
        found = ids(check_schema_constraints(tool))
        self.assertIn("AS-SCHEMA-007", found)
        self.assertIn("AS-SCHEMA-008", found)

    def test_free_form_object(self):
        tool = make_tool(properties={"options": {"type": "object"}})
        self.assertIn("AS-SCHEMA-009", ids(check_schema_constraints(tool)))


if __name__ == "__main__":
    unittest.main()
