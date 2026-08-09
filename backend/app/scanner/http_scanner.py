import time

import httpx


async def scan_http(target: str) -> dict:
    start_time = time.perf_counter()

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=10.0
        ) as client:

            response = await client.get(target)

        response_time = round(
            (time.perf_counter() - start_time) * 1000,
            2
        )

        return {
            "success": True,
            "status_code": response.status_code,
            "final_url": str(response.url),
            "https": response.url.scheme == "https",
            "response_time_ms": response_time,
            "content_type": response.headers.get("content-type"),
            "server": response.headers.get("server"),
            "headers": dict(response.headers),
        }

    except httpx.RequestError as error:
        return {
            "success": False,
            "error": str(error)
        }