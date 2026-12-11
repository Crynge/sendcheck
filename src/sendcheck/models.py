"""Data model for a sendcheck audit: findings, passes, and the score.

Scoring is deliberately boring and auditable. Each category owns a fixed
slice of 100 points; a finding deducts points only from its own category,
and a category can never go below zero. So a domain with five SPF problems
loses at most the 30 SPF points, and the score breakdown in the report
always adds up to the headline number.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_ORDER = {name: i for i, name in enumerate(SEVERITIES)}

# Category -> points it contributes to the 100-point score.
CATEGORY_POINTS = {
    "spf": 30,
    "dmarc": 30,
    "dkim": 25,
    "domain": 15,  # MX / address records / alignment
}


@dataclass
class Finding:
    id: str
    category: str  # one of CATEGORY_POINTS
    severity: str  # one of SEVERITIES
    title: str
    detail: str
    fix: str
    points: int  # deducted from the category
    evidence: str = ""  # the actual record / value seen, when there is one

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
            "points_deducted": self.points,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    domain: str
    findings: list[Finding] = field(default_factory=list)
    passes: list[str] = field(default_factory=list)
    records: dict = field(default_factory=dict)  # what was actually seen
    source: str = "live DNS"

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def ok(self, message: str) -> None:
        self.passes.append(message)

    @property
    def sorted_findings(self) -> list[Finding]:
        """Prioritised fix list: worst severity first, then biggest deduction."""
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER[f.severity], -f.points, f.id),
        )

    def category_scores(self) -> dict[str, dict]:
        scores = {}
        for category, maximum in CATEGORY_POINTS.items():
            deducted = sum(f.points for f in self.findings if f.category == category)
            scores[category] = {
                "score": max(0, maximum - deducted),
                "max": maximum,
            }
        return scores

    @property
    def score(self) -> int:
        return sum(c["score"] for c in self.category_scores().values())

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 70:
            return "C"
        if s >= 55:
            return "D"
        return "F"

    def worst_severity(self) -> str | None:
        if not self.findings:
            return None
        return min(self.findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity

    def counts(self) -> dict[str, int]:
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}

    def to_dict(self) -> dict:
        return {
            "domain": self.domain,
            "source": self.source,
            "score": self.score,
            "grade": self.grade,
            "category_scores": self.category_scores(),
            "finding_counts": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings],
            "passes": self.passes,
            "records": self.records,
        }
