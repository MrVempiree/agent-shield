"""Shared test helpers. Tool definitions are built programmatically."""
from agent_shield.loader import normalise_tool


def make_tool(name="get_weather", description="Get the current weather.",
              properties=None, required=None, **extra):
    if properties is None:
        properties = {"city": {"type": "string", "maxLength": 80,
                               "description": "City name"}}
    tool = {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": properties,
            "required": required if required is not None else list(properties),
        },
    }
    tool.update(extra)
    return normalise_tool(tool)


def ids(findings):
    return [f.check_id for f in findings]
