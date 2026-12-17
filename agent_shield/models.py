"""Core data model: severities and findings."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls(value.strip().lower())


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    severity: Severity
    tool: str
    evidence: str
    fix: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.tool, f.check_id, f.title))


def summary(findings: list[Finding]) -> dict:
    counts = {s.value: 0 for s in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    counts["total"] = len(findings)
    return counts
