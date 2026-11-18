import time

import httpx

from app.scanner.safe_http import PinnedHTTPClient, UnsafeTargetError


async def scan_http(target: str, pinned_ips: list[str] | None = None) -> dict:
    start_time = time.perf_counter()

    try:
        async with PinnedHTTPClient(target, pinned_ips) as client:
            response = await client.get(target, timeout=10.0)

        response_time = round(
            (time.perf_counter() - start_time) * 1000,
            2
        )

        return {
            "success": True,
            "status_code": response.status_code,
            "final_url": target,
            "https": response.url.scheme == "https",
            "response_time_ms": response_time,
            "content_type": response.headers.get("content-type"),
            "server": response.headers.get("server"),
            "headers": dict(response.headers),
        }

    except (httpx.RequestError, UnsafeTargetError) as error:
        return {
            "success": False,
            "error": str(error) or type(error).__name__
        }
