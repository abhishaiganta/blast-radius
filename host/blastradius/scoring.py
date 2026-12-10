"""
Blast-radius scoring.

A probe result is a list of "findings", each describing one isolation channel
and whether a (possibly unprivileged) process could reach through it. We turn
that into a single 0-100 "blast radius score": 0 means a compromised process is
fully contained, 100 means it can reach everything. Lower is better.

The score is a weighted sum of reachable channels, normalised against the worst
case where every channel is wide open. Weights come from each finding's
severity (0-3). This keeps the score honest: closing a high-severity channel
(e.g. mapping physical memory) moves the needle far more than a low one.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Iterable

SEVERITY_WEIGHT = {0: 0, 1: 1, 2: 3, 3: 6}

CATEGORY_LABEL = {
    "timing": "Timing / scheduling",
    "memory": "Memory",
    "ipc": "Message passing / IPC",
    "namespace": "Path & name space",
    "privilege": "Privileged operations",
}


@dataclass
class Finding:
    id: str
    title: str
    category: str
    reachable: bool
    severity: int
    observed: str
    expected: str
    fix: str

    @classmethod
    def from_json(cls, d: dict) -> "Finding":
        return cls(
            id=d["id"], title=d["title"], category=d.get("category", "other"),
            reachable=bool(d["reachable"]), severity=int(d.get("severity", 0)),
            observed=d.get("observed", ""), expected=d.get("expected", ""),
            fix=d.get("fix", ""),
        )

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT.get(self.severity, 1)


def score(findings: Iterable[Finding]) -> int:
    """Return a 0-100 blast-radius score (0 = fully contained).

    Severity is intrinsic (how bad the channel is WHEN open), reported by the
    probe whether or not it is currently reachable. So the denominator - the sum
    of every channel's weight - is identical for the stock and hardened scans,
    and the two scores are directly comparable.
    """
    findings = list(findings)
    worst = sum(f.weight for f in findings) or 1
    actual = sum(f.weight for f in findings if f.reachable)
    return round(100 * actual / worst)


def grade(s: int) -> str:
    if s == 0:
        return "A"
    if s < 15:
        return "B"
    if s < 35:
        return "C"
    if s < 60:
        return "D"
    return "F"


def regressions(baseline: list[Finding], current: list[Finding]) -> list[Finding]:
    """Channels reachable in `current` that were contained in `baseline`.

    This is the CI signal: a config change that re-opens an isolation channel
    shows up here, so a pipeline can fail the build on isolation regressions.
    """
    base = {f.id: f.reachable for f in baseline}
    return [f for f in current if f.reachable and not base.get(f.id, False)]


def summarize(findings: list[Finding]) -> dict:
    reachable = [f for f in findings if f.reachable]
    by_cat: dict[str, list[Finding]] = {}
    for f in findings:
        by_cat.setdefault(f.category, []).append(f)
    return {
        "score": score(findings),
        "grade": grade(score(findings)),
        "total": len(findings),
        "reachable": len(reachable),
        "contained": len(findings) - len(reachable),
        "high": len([f for f in reachable if f.severity >= 3]),
        "by_category": by_cat,
    }
