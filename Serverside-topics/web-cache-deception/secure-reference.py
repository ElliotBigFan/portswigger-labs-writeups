"""Secure reference patterns for the exact-match WCD lab.

This file is intentionally kept outside the vulnerable web application.
It demonstrates the two controls that matter most: one canonical path
policy and private handling for session-dependent HTML.
"""

import posixpath
from urllib.parse import unquote

from aiohttp import web


def canonicalize_path(path: str) -> str:
    """Reject ambiguous delimiters before routing or cache-key creation."""
    decoded = unquote(path)

    if ";" in decoded or "\\" in decoded:
        raise web.HTTPBadRequest(text="Ambiguous path delimiter")

    normalized = posixpath.normpath(decoded)
    return normalized if normalized.startswith("/") else "/" + normalized


def private_account_response(body: str) -> web.Response:
    """Account HTML is private even when a URL resembles a static file."""
    return web.Response(
        text=body,
        content_type="text/html",
        headers={"Cache-Control": "private, no-store"},
    )


async def safe_account(request: web.Request, body: str) -> web.Response:
    """Route only the canonical account path and never cache its HTML."""
    path = canonicalize_path(request.raw_path.split("?", 1)[0])

    if path != "/my-account":
        raise web.HTTPNotFound(text="Unknown account path")

    return private_account_response(body)
