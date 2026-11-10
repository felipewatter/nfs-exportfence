"""Portable JSON/SARIF report generation (stable, no timestamps)."""
from __future__ import annotations
import json
from .engine import RULES
from .model import Finding


def to_sarif(findings: list[Finding]) -> dict:
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "NFS ExportFence", "version": "1.0.0",
                     "informationUri": "https://github.com/felipewatter/nfs-exportfence",
                     "rules": [{"id": rid, "name": rid, "shortDescription": {"text": info[1]},
                                "defaultConfiguration": {"level": levels[info[0]]},
                                "properties": {"precision": "medium", "tags": ["security", "nfs"]}}
                               for rid, info in sorted(RULES.items())]}},
            "results": [{
                "ruleId": f.rule_id,
                "level": levels[f.severity],
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.source.replace("\\", "/")},
                                                    "region": {"startLine": f.line}}}],
                "partialFingerprints": {"nfsExportFence/v1": f.fingerprint},
                "properties": {"severity": f.severity, "exportPath": f.path, "client": f.client,
                               "remediation": f.remediation},
            } for f in findings],
        }],
    }


def render(findings: list[Finding], fmt: str) -> str:
    if fmt == "sarif": return json.dumps(to_sarif(findings), indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if fmt == "json": return json.dumps({"schema_version": 1, "findings": [f.data() for f in findings], "total": len(findings)}, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if not findings: return "Nenhum achado de política no snapshot fornecido.\n"
    return "\n".join(f"[{f.severity.upper()}] {f.rule_id} {f.source}:{f.line} {f.path} {f.client} — {f.message}" for f in findings) + "\n"
