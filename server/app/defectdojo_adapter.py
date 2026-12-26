import json
from typing import Any

from app.schemas import CheckStatus, ReportPayload

SEVERITY_BY_CATEGORY = {
    "disk_encryption": "High",
    "endpoint_security": "High",
    "remote_access": "Medium",
    "updates": "High",
    "identity_policy": "Medium",
    "network_services": "Low",
    "software": "Info",
    "host": "Info",
}


def to_defectdojo_generic_findings(report: ReportPayload) -> dict[str, Any]:
    """
    Convert failed checks in a ReportPayload into DefectDojo's Generic Findings Import JSON format.
    Findings are never closed by agent silence; DefectDojo reimport uses close_old_findings=false.
    """
    findings = []
    for chk in report.checks:
        if chk.status != CheckStatus.FAIL:
            continue
        severity = SEVERITY_BY_CATEGORY.get(chk.category.value, "Medium")
        findings.append(
            {
                "title": f"[{report.host.hostname}] {chk.check_id}: {chk.summary}",
                "date": report.generated_at.date().isoformat(),
                "severity": severity,
                "description": (
                    f"Host: {report.host.hostname} ({report.host.os_name} {report.host.os_version} / {report.host.arch})\n"
                    f"Category: {chk.category.value}\n"
                    f"Evidence: {json.dumps(chk.evidence, sort_keys=True)}"
                ),
                "mitigation": f"Review and remediate endpoint posture check '{chk.check_id}' on {report.host.hostname}.",
                "active": True,
                "verified": True,
                "unique_id_from_tool": f"{report.agent_id}:{chk.check_id}",
                "tags": ["endpoint-agent", report.host.os_family, chk.category.value],
            }
        )
    return {"findings": findings}
