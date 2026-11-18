from datetime import datetime, timezone
from html import escape
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import get_current_user
from app.api.routes.dashboard import _history_item, _owned_scan, result_details
from app.analysis.coverage import OWASP_IDS, is_assessed
from app.analysis.engine import sort_findings
from app.analysis.models import AnalysisResult
from app.database.session import get_db
from app.models.user import User
from app.api.dashboard_schemas import ReportDocument, ReportModuleError

router = APIRouter(tags=["reports"])
MAX_REPORT_BYTES = 5 * 1024 * 1024


@router.get(
    "/reports/{scan_id}",
    responses={200: {"content": {
        "application/json": {"schema": ReportDocument.model_json_schema()},
        "text/html": {"schema": {"type": "string"}},
    }}, 404: {"description": "Scan is not owned by the authenticated user."},
        409: {"description": "Scan is not completed."}, 413: {"description": "Report exceeds the size limit."}},
)
async def download_report(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    output_format: Literal["json", "html"] = Query(default="json", alias="format"),
):
    scan = await _owned_scan(db, user, str(scan_id))
    if scan.status.value != "completed" or not scan.analysis_payload:
        raise HTTPException(status_code=409, detail="A report is available only after a scan completes successfully.")
    _, module_errors, limitations = result_details(scan)
    document = ReportDocument(
        generated_at=datetime.now(timezone.utc),
        scan=_history_item(scan),
        analysis=AnalysisResult.model_validate(scan.analysis_payload),
        owasp_coverage=scan.coverage_payload or {},
        module_errors=[
            ReportModuleError(module=str(e.get("module", "unknown")), message=str(e.get("message", "")))
            for e in module_errors
        ],
        limitations=limitations,
        discovery=scan.discovery_payload,
    )

    filename = f"cyberlens-report-{scan.id}.{output_format}"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
    }
    if output_format == "json":
        content = document.model_dump_json(indent=2)
        media_type = "application/json"
    else:
        content = _render_html(document)
        media_type = "text/html; charset=utf-8"
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
    if len(content.encode("utf-8")) > MAX_REPORT_BYTES:
        raise HTTPException(status_code=413, detail="The generated report exceeds the 5 MiB limit.")
    return Response(content=content, media_type=media_type, headers=headers)


def _render_html(report: ReportDocument) -> str:
    scan = report.scan
    summary = report.analysis.summary
    rows = []
    # Re-sort so reports for scans stored before ordering was fixed are also correct.
    for finding in sort_findings(report.analysis.findings):
        texts = list(dict.fromkeys(ref.summary for ref in finding.evidence if ref.summary))
        evidence = "<br>".join(escape(t) for t in texts) or "No evidence recorded."
        sources = "+".join(finding.sources or [finding.source])
        confidence_note = "verified" if finding.verified else "unverified"
        merged = f"; {len(finding.merged_ids)} duplicate(s) merged" if finding.merged_ids else ""
        rows.append(
            "<tr>"
            f"<td>{escape(finding.owasp_category or 'Unmapped')}</td>"
            f"<td>{escape(finding.severity.upper())}</td>"
            f"<td>{escape(finding.title)}<br><small>{escape(finding.description)}</small></td>"
            f"<td>{escape(finding.confidence)} ({finding.confidence_score:.2f})"
            f"<br><small>{escape(confidence_note)}; source: {escape(sources)}{escape(merged)}</small></td>"
            f"<td>{evidence}</td>"
            f"<td>{escape(finding.recommendation or 'No remediation guidance available.')}</td>"
            "</tr>"
        )
    finding_rows = "".join(rows) or '<tr><td colspan="6">No findings were recorded.</td></tr>'
    status_text = scan.status + (" (partial: some modules failed)" if scan.partial else "")
    error_items = "".join(
        f"<li><b>{escape(e.module)}</b>: {escape(e.message)}</li>" for e in report.module_errors
    ) or "<li>No module errors were recorded.</li>"
    limitation_items = "".join(f"<li>{escape(text)}</li>" for text in report.limitations) \
        or "<li>No limitations were recorded for this scan.</li>"
    coverage = report.analysis.owasp_coverage or report.owasp_coverage
    coverage_rows = "".join(
        f"<tr><td>{cat}</td><td>{'Assessed' if is_assessed(coverage.get(cat)) else 'Not assessed'}</td>"
        f"<td>{escape(coverage.get(cat) or 'not_reported')}</td></tr>"
        for cat in OWASP_IDS
    )
    used = ", ".join(report.analysis.sources_used) or "none"
    discovery_html = ""


    if report.discovery:
        endpoints = report.discovery.get("endpoints") or []
        forms = report.discovery.get("forms") or []
        ep_rows = []
        for ep in endpoints[:50]:
            params_str = ", ".join(p.get("name", "") for p in ep.get("parameters") or []) or "-"
            status_str = str(ep.get("status_code")) if ep.get("status_code") else "-"
            ep_rows.append(
                f"<tr><td>{escape(ep.get('path', ''))}</td><td>{escape(ep.get('method', 'GET'))}</td>"
                f"<td>{escape(ep.get('source', ''))}</td><td>{escape(status_str)}</td>"
                f"<td><small>{escape(params_str)}</small></td></tr>"
            )
        discovery_html = (
            f"<h2>Attack Surface & Discovered Endpoints</h2>"
            f"<p>Discovered {len(endpoints)} internal endpoint(s) and {len(forms)} form(s) "
            f"across {report.discovery.get('pages_crawled', 0)} crawled page(s).</p>"
            f"<table><thead><tr><th>Path</th><th>Method</th><th>Source</th><th>Status</th><th>Parameters</th></tr></thead>"
            f"<tbody>{''.join(ep_rows) or '<tr><td colspan=\"5\">No endpoints discovered.</td></tr>'}</tbody></table>"
        )

    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>CyberLens report {escape(scan.id)}</title>"
        "<style>body{font:16px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#17202a}"
        "table{border-collapse:collapse;width:100%;font-size:14px}th,td{border:1px solid #bbb;padding:.55rem;text-align:left;vertical-align:top}"
        "th{background:#edf2f7}small{display:block;margin-top:.4rem}</style></head><body>"
        "<h1>CyberLens Security Assessment</h1>"
        f"<p><b>Target:</b> {escape(scan.target)}<br><b>Scan:</b> {escape(scan.id)}"
        f"<br><b>Mode:</b> {escape(scan.mode)}<br><b>Status:</b> {escape(status_text)}"
        f"<br><b>Generated:</b> {report.generated_at.isoformat()}</p>"
        f"<h2>Risk summary</h2><p>Risk score: {summary.risk_score}/100 ({escape(summary.risk_level)}); "
        f"{summary.total_findings} findings across {summary.total_groups} correlated groups "
        f"({summary.duplicates_merged} duplicate(s) merged). Scan data used: {escape(used)}.</p>"
        f"{discovery_html}"
        "<h2>OWASP Top 10 coverage</h2><p>Categories that were not assessed are not a pass.</p>"
        "<table><thead><tr><th>Category</th><th>Assessment</th><th>Status</th></tr></thead>"
        f"<tbody>{coverage_rows}</tbody></table>"
        f"<h2>Module errors</h2><ul>{error_items}</ul>"
        f"<h2>Scan limitations</h2><ul>{limitation_items}</ul>"
        "<h2>Findings</h2><table><thead><tr><th>OWASP</th><th>Severity</th><th>Finding</th>"
        "<th>Confidence</th><th>Evidence</th><th>Remediation</th></tr></thead>"
        f"<tbody>{finding_rows}</tbody></table></body></html>"
    )


