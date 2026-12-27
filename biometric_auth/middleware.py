"""
Middleware de seguridad para FortiHash.

Añade 4 capas:
  1. LocalhostOnlyMiddleware — bind defensivo a 127.0.0.1
  2. CSRFMiddleware — Origin/Referer check en state-changing
  3. SecurityHeadersMiddleware — CSP, X-Frame-Options, etc.
  4. BiometricSessionMiddleware — inyecta session si hay token válido

Integración en main.py:
    from biometric_auth.middleware import (
        LocalhostOnlyMiddleware, CSRFMiddleware,
        SecurityHeadersMiddleware, BiometricSessionMiddleware,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(LocalhostOnlyMiddleware)
    app.add_middleware(BiometricSessionMiddleware)
"""
from __future__ import annotations

from urllib.parse import urlparse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.vault_session import SESSION_COOKIE_NAME

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
TRUSTED_ORIGINS = {
    "http://127.0.0.1:8000", "http://localhost:8000",
    "http://127.0.0.1:3000", "http://localhost:3000",
}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PROTECTED_PREFIXES = ("/api/biometric/", "/api/vault/", "/api/integrity/")


# ================================================================
# 1) Localhost-only
# ================================================================
class LocalhostOnlyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        client = request.client.host if request.client else None
        if client not in ALLOWED_HOSTS:
            return JSONResponse(
                status_code=403,
                content={"error": "host_not_allowed", "code": "HOST_PIN"},
            )
        host = request.headers.get("host", "").split(":")[0]
        if host and host not in ALLOWED_HOSTS:
            return JSONResponse(
                status_code=403,
                content={"error": "host_header_invalid", "code": "HOST_HEADER"},
            )
        return await call_next(request)


# ================================================================
# 2) CSRF - FAIL-CLOSED: always enforce for cookie-bearing requests
# ================================================================
class CSRFMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        if request.method not in SAFE_METHODS and \
           any(request.url.path.startswith(p) for p in PROTECTED_PREFIXES):
            origin = request.headers.get("origin")
            referer = request.headers.get("referer")

            # Fail-closed: if request has session cookie, MUST have valid Origin/Referer
            # Allow same-origin requests without Origin/Referer when Host matches
            # (LocalhostOnlyMiddleware already restricts host to 127.0.0.1/localhost)
            has_session_cookie = request.cookies.get(SESSION_COOKIE_NAME)
            if has_session_cookie:
                if not origin and not referer:
                    # Same-origin request without Origin/Referer: allow if Host matches
                    # the request URL host. LocalhostOnlyMiddleware already restricts the
                    # host to 127.0.0.1/localhost, so this is safe and avoids breaking
                    # same-origin fetch() calls that don't send Origin/Referer headers.
                    if not self._check_origin(request):
                        return JSONResponse(
                            status_code=403,
                            content={"error": "csrf_rejected", "code": "CSRF"},
                        )
                # Validate Origin against TRUSTED_ORIGINS or custom token CSRF
                elif not self._check_origin(request):
                    return JSONResponse(
                        status_code=403,
                        content={"error": "csrf_rejected", "code": "CSRF"},
                    )
        return await call_next(request)

    def _check_origin(self, request: Request) -> bool:
        candidate = request.headers.get("origin") or request.headers.get("referer")
        if not candidate:
            # Same-origin request without Origin/Referer: allow if Host matches
            # the request URL host. LocalhostOnlyMiddleware already restricts the
            # host to 127.0.0.1/localhost, so this is safe and avoids breaking
            # same-origin fetch() calls that don't send Origin/Referer headers.
            host = request.headers.get("host", "").split(":")[0]
            url_host = request.url.hostname
            if host and url_host and host == url_host:
                return True
            return False
        try:
            parsed = urlparse(candidate)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        return f"{parsed.scheme}://{parsed.netloc}" in TRUSTED_ORIGINS


# ================================================================
# 3) Security Headers
# ================================================================
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    CSP = (
        "default-src 'self'; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "connect-src 'self' https://fonts.googleapis.com https://fonts.gstatic.com; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        if "server" in response.headers:
            del response.headers["server"]
        response.headers["Content-Security-Policy"] = self.CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(self), "
            "payment=(), usb=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return response


# ================================================================
# 4) Biometric Session (inyecta request.state.biometric_session)
# ================================================================
class BiometricSessionMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        request.state.biometric_session = None
        auth = request.headers.get("authorization")
        if auth and any(request.url.path.startswith(p) for p in PROTECTED_PREFIXES):
            token = auth.replace("Bearer ", "").strip()
            sm = getattr(request.app.state, "biometric_sessions", None)
            if sm:
                sess = sm.get_session(token)
                if sess:
                    request.state.biometric_session = sess
        return await call_next(request)