"""agent-shield: AI agent / MCP tool-abuse tester (tool layer, not prompt layer)."""

__version__ = "0.1.0"

from .audit import audit_tools  # noqa: E402,F401
from .models import Finding, Severity  # noqa: E402,F401
