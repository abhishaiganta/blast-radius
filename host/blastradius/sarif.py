"""
Export a Blast Radius scan as SARIF 2.1.0.

SARIF is the standard static-analysis result format that GitHub code scanning,
Azure DevOps, and most security dashboards ingest. Emitting it means a Blast
Radius scan of your QNX image shows up as alerts in your Security tab — the same
place your other code-scanning results live. Each *reachable* isolation channel
becomes one result; severity maps to SARIF level (high->error, med->warning,
low->note). Contained channels produce no alert.
"""
from __future__ import annotations
import json
from .scoring import Finding, CATEGORY_LABEL, ffi_category

TOOL_URI = "https://github.com/abhishaiganta/blast-radius"
_LEVEL = {3: "error", 2: "warning", 1: "note", 0: "note"}


def _rule(f: Finding) -> dict:
    return {
        "id": f.id,
        "name": "".join(w.capitalize() for w in f.id.split("_")),
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": f"{f.title}. Expected for a contained task: {f.expected}"},
        "helpUri": TOOL_URI,
        "help": {"text": f"Fix: {f.fix}"},
        "defaultConfiguration": {"level": _LEVEL.get(f.severity, "note")},
        "properties": {
            "category": CATEGORY_LABEL.get(f.category, f.category),
            "ffiCategory": ffi_category(f.id),
            "severity": f.severity,
            "tags": ["qnx", "isolation", "freedom-from-interference",
                     "iso26262", f.category, ffi_category(f.id)],
        },
    }


def _result(f: Finding, idx: int, target: str) -> dict:
    return {
        "ruleId": f.id,
        "level": _LEVEL.get(f.severity, "note"),
        "message": {"text": f"{f.title} is REACHABLE on {target}: {f.observed}. Fix: {f.fix}"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": "qnx-image", "uriBaseId": "TARGET"},
                "region": {"startLine": idx + 1},
            },
            "logicalLocations": [{"name": f.id, "kind": "resource"}],
        }],
        "partialFingerprints": {"blastRadiusChannel": f.id},
        "properties": {"severity": f.severity, "category": f.category},
    }


def to_sarif(scan: dict, target: str = "QNX target") -> dict:
    findings = [Finding.from_json(x) for x in scan.get("findings", [])]
    reachable = [f for f in findings if f.reachable]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "BlastRadius",
                "informationUri": TOOL_URI,
                "version": "1.0.0",
                "rules": [_rule(f) for f in findings],
            }},
            "originalUriBaseIds": {"TARGET": {"uri": "file:///"}},
            "results": [_result(f, i, target) for i, f in enumerate(reachable)],
            "properties": {
                "uid": scan.get("uid"),
                "reachable": len(reachable),
                "total": len(findings),
            },
        }],
    }


def dumps(scan: dict, target: str = "QNX target") -> str:
    return json.dumps(to_sarif(scan, target), indent=2)
