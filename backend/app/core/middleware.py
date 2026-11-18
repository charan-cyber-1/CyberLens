"""Security middlewares for CyberLens backend."""

from __future__ import annotations

import json
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import settings


class RequestBodyLimitMiddleware:
    """Reject requests with bodies exceeding the configured size limit with HTTP 413.
    
    Checks both explicit Content-Length headers and monitors chunked/streaming
    request streams to prevent payload size denial-of-service.
    """

    def __init__(self, app: ASGIApp, max_size: int | None = None) -> None:
        self.app = app
        self._max_size = max_size

    @property
    def max_size(self) -> int:
        return self._max_size if self._max_size is not None else settings.MAX_REQUEST_BODY_SIZE

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        content_length_str = headers.get("content-length")
        limit = self.max_size

        if content_length_str:
            try:
                content_length = int(content_length_str)
                if content_length > limit:
                    response = JSONResponse(
                        status_code=413,
                        content={"detail": f"Request payload exceeds the maximum allowed size of {limit} bytes."},
                    )
                    await response(scope, receive, send)
                    return
            except (ValueError, TypeError):
                pass

        received_bytes = 0

        async def limited_receive():
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > limit:
                    # Signal payload too large
                    raise PayloadTooLargeError(f"Request payload exceeds the maximum allowed size of {limit} bytes.")
            return message

        try:
            await self.app(scope, limited_receive, send)
        except PayloadTooLargeError as exc:
            response = JSONResponse(
                status_code=413,
                content={"detail": str(exc)},
            )
            await response(scope, receive, send)


class PayloadTooLargeError(Exception):
    """Raised when streaming body exceeds maximum allowable bytes."""
