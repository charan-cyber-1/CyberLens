from fastapi import APIRouter

from app.schemas import ScanRequest
from app.scanner.http_scanner import scan_http
from app.scanner.security_headers import analyze_security_headers
from app.scanner.owasp.registry import run_owasp_scanners


api_router = APIRouter(prefix="/api")


@api_router.post("/scan")
async def create_scan(request: ScanRequest):

    # 1. HTTP reconnaissance
    http_result = await scan_http(str(request.target))

    if not http_result["success"]:
        return {
            "status": "failed",
            "target": str(request.target),
            "http": http_result,
            "findings": [],
        }

    # 2. Security header analysis
    security_header_findings = analyze_security_headers(
        http_result["headers"]
    )

    # 3. Run registered OWASP scanners
    owasp_findings = run_owasp_scanners(
        security_header_findings
    )

    # 4. Return final scan report
    return {
        "status": "completed",
        "target": str(request.target),
        "http": http_result,
        "findings": [
            finding.model_dump()
            for finding in owasp_findings
        ],
    }