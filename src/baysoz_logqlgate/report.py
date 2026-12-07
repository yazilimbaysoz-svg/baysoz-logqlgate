"""Report renderers (text, JSON, SARIF 2.1.0).

Built by Baysöz Labs (baysozlabs@proton.me).
"""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"


def render_json(results: list[dict]) -> str:
    payload = {
        "tool": {
            "name": "baysoz-logqlgate",
            "version": __version__,
            "vendor": "Baysöz Labs",
            "contact": "baysozlabs@proton.me",
        },
        "results": results,
        "summary": _summary(results),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _summary(results: list[dict]) -> dict[str, Any]:
    findings = [f for r in results for f in r["findings"]]
    return {
        "files": len(results),
        "queries": sum(r["queries"] for r in results),
        "findings": len(findings),
        "errors": sum(1 for f in findings if f["severity"] == "error"),
        "warnings": sum(1 for f in findings if f["severity"] == "warning"),
        "notes": sum(1 for f in findings if f["severity"] == "note"),
        "ok": all(r["ok"] for r in results),
    }


def render_text(results: list[dict]) -> str:
    lines: list[str] = []
    summary = _summary(results)
    for r in results:
        status = "OK" if r["ok"] else "FAIL"
        lines.append(
            f"[{status}] {r['file']} (queries={r['queries']}, findings={len(r['findings'])})"
        )
        for f in r["findings"]:
            loc = f"q{f['query_index']}"
            if "span" in f:
                loc = f"q{f['query_index']}:{f['span']['start']['line']}:{f['span']['start']['column']}"
            lines.append(f"  - {f['severity'].upper()} {f['rule_id']} {loc} {f['message']}")
            if f.get("help"):
                lines.append(f"    help: {f['help']}")
    lines.append(
        "Summary: files={files} queries={queries} findings={findings} errors={errors} warnings={warnings} notes={notes} ok={ok}".format(
            **summary
        )
    )
    return "\n".join(lines) + "\n"


def render_sarif(results: list[dict]) -> str:
    rules = []
    seen: set[str] = set()
    for r in results:
        for f in r["findings"]:
            rid = f["rule_id"]
            if rid in seen:
                continue
            seen.add(rid)
            meta = RULES.get(rid)
            rules.append(
                {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": meta.description if meta else rid},
                    "fullDescription": {"text": meta.description if meta else rid},
                    "defaultConfiguration": {"level": _sarif_level((meta.severity.value if meta else f["severity"]))},
                    "helpUri": "https://github.com/yazilimbaysoz-svg/baysoz-logqlgate",
                    "properties": {"tags": ["logql", "observability", "loki", "static-analysis"]},
                }
            )

    sarif_results = []
    for r in results:
        for f in r["findings"]:
            sarif_results.append(_sarif_result(r["file"], f))

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-logqlgate",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-logqlgate",
                        "rules": rules,
                        "organization": "Baysöz Labs",
                        "semanticVersion": __version__,
                        "properties": {"contact": "baysozlabs@proton.me"},
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def _sarif_level(severity: str) -> str:
    if severity == "error":
        return "error"
    if severity == "warning":
        return "warning"
    return "note"


def _sarif_result(file_name: str, finding: dict[str, Any]) -> dict[str, Any]:
    start_line = 1
    start_col = 1
    if "span" in finding:
        # map to query line in source file when available
        base_line = int(finding.get("query_line", 1))
        start_line = base_line
        start_col = int(finding["span"]["start"]["column"])
    else:
        start_line = int(finding.get("query_line", 1))

    region = {"startLine": max(1, start_line), "startColumn": max(1, start_col)}
    result: dict[str, Any] = {
        "ruleId": finding["rule_id"],
        "level": _sarif_level(finding["severity"]),
        "message": {"text": finding["message"]},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": file_name.replace("\\", "/")},
                    "region": region,
                }
            }
        ],
    }
    if finding.get("help"):
        result["fixes"] = []
    return result
