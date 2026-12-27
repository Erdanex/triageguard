from __future__ import annotations

from typing import Any


_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def report_to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    findings = report.get("findings") or []
    rule_ids = sorted({str(item.get("rule_id") or "security.finding") for item in findings})
    rules = [
        {
            "id": rule_id,
            "shortDescription": {"text": rule_id.replace(".", " ")[:200]},
        }
        for rule_id in rule_ids
    ]
    results = []
    for finding in findings:
        rule_id = str(finding.get("rule_id") or "security.finding")
        file_name = str(finding.get("file") or "").replace("\\", "/")
        if not file_name or file_name.startswith("/") or ".." in file_name.split("/"):
            continue
        start = max(1, int(finding.get("start_line") or 1))
        end = max(start, int(finding.get("end_line") or start))
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _LEVELS.get(str(finding.get("severity", "medium")).lower(), "warning"),
            "message": {"text": str(finding.get("description") or finding.get("title") or rule_id)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": file_name},
                    "region": {"startLine": start, "endLine": end},
                }
            }],
        }
        if finding.get("recommendation"):
            result["message"]["text"] += "\nRecommendation: " + str(finding["recommendation"])
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "TriageGuard",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
