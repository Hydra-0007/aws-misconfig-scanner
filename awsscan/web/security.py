"""Protections for a dashboard that handles AWS keys on localhost.

- Host check (TrustedHostMiddleware in app.py): blocks DNS-rebinding attacks,
  where a malicious website points its own domain at 127.0.0.1.
- CSRF token plus Origin check on every form post: blocks other websites from
  submitting forms to the dashboard.
- Strict security headers: no third-party scripts, no framing, no caching of
  pages that show findings.
"""

from __future__ import annotations

import secrets

from fastapi import HTTPException, Request
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

ALLOWED_HOSTS = ["127.0.0.1", "localhost"]

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


async def require_csrf(request: Request) -> None:
    """FastAPI dependency for every POST route.

    The CSRF token is the main protection: other websites can't read it. The
    Origin check is a second layer for browsers that send a real Origin.
    Browsers send "Origin: null" in some privacy setups, so "null" falls back
    to the token check alone.
    """
    origin = request.headers.get("origin")
    if origin not in (None, "null") and origin != f"{request.url.scheme}://{request.url.netloc}":
        raise HTTPException(status_code=403, detail="This request came from another website.")
    form = await request.form()
    token = form.get("csrf_token")
    if not isinstance(token, str) or not secrets.compare_digest(token, request.app.state.csrf_token):
        raise HTTPException(
            status_code=403,
            detail="This form has expired. Go back, reload the page and try again.",
        )


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        is_static = scope.get("path", "").startswith("/static/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                # "same-origin" keeps local URLs from leaking to other sites and still
                # lets the browser send our own Origin on form posts. ("no-referrer"
                # makes browsers send "Origin: null", which broke the forms.)
                headers["Referrer-Policy"] = "same-origin"
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                headers["Cross-Origin-Resource-Policy"] = "same-origin"
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
                if not is_static:
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_headers)
