#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 Shared implementation for the white-box reimplementation of
 PortSwigger Web Security Academy — Lab: "Web cache poisoning with
 multiple headers"  (PRACTITIONER)

 This module contains EVERYTHING both server variants need: the aiohttp
 application (storefront + /resources/js/tracking.js), an in-process cache
 layer that behaves like the academy's cache (X-Cache / Age headers), the
 X-Forwarded-Host / X-Forwarded-Scheme redirect logic, and the HTML.

 Two entry points build the same app with one behaviour flag:
   • server.py          → build_app(secure=False)   (VULNERABLE)
   • secure_server.py   → build_app(secure=True)    (FIXED)

 THE VULNERABILITY IN ONE SENTENCE
   The app builds an HTTPS redirect from `X-Forwarded-Scheme` +
   `X-Forwarded-Host` — both attacker-controlled — and the cache keys the
   response ONLY on the request URL (path + query). So a single poisoned
   request (with the two headers + any cache-buster) stores a 302 whose
   Location points at the attacker's server, and every subsequent visitor
   requesting the SAME URL gets that stored 302 — even a clean request with
   NO headers. The cache has poisoned a URL the victim will request.

   The fix (secure_server.py): the cache adds `Vary: X-Forwarded-Host,
   X-Forwarded-Scheme` so poisoned variants can never be served to clean
   requests, AND the redirect only honours X-Forwarded-Host/Scheme when they
   come from trusted reverse proxies (in the local lab: never) — it falls
   back to the request's real Host + ws/wss scheme.
═══════════════════════════════════════════════════════════════════════════
"""

import json
import os
import time

from aiohttp import web

# ── Runtime configuration ──────────────────────────────────────────────────
LAB_ID = os.environ.get("LAB_ID", "academy")
PORT = int(os.environ.get("PORT", "3000"))
MAIN_HOST = f"{LAB_ID}.lvh.me"
CACHE_TTL = int(os.environ.get("CACHE_TTL", "60"))  # seconds

# The "exploit server" (cross-site origin) that the redirect can point at.
EXPLOIT_ORIGIN = os.environ.get("EXPLOIT_ORIGIN", f"http://localhost:9443")

# ── In-process cache ───────────────────────────────────────────────────────
# key = path + "?" + query   →   (status, headers, body_utf8, stored_at)
# This mimics a CDN that keys purely on the request URL: header variants are
# NOT part of the cache key, which is exactly what makes the lab solvable.
CACHE = {}


def cache_key(request):
    qs = request.query_string
    return request.path + (("?" + qs) if qs else "")


def cache_get(request):
    key = cache_key(request)
    entry = CACHE.get(key)
    if not entry:
        return None
    if time.time() - entry["stored_at"] > CACHE_TTL:
        CACHE.pop(key, None)
        return None
    return entry


def cache_store(request, resp):
    """Store a cacheable response (200/302 GET responses; never Set-Cookie,
    never no-store), returning a copy for the current requester."""
    if request.method != "GET":
        return resp
    if resp.status not in (200, 302):
        return resp
    if "Set-Cookie" in resp.headers:
        return resp
    if "no-store" in resp.headers.get("Cache-Control", ""):
        return resp
    body = resp.body if isinstance(resp.body, bytes) else (resp.body or b"")
    CACHE[cache_key(request)] = {
        "status": resp.status,
        "headers": {k: v for k, v in resp.headers.items()},
        "body": body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body),
        "stored_at": time.time(),
    }
    return resp


def cache_serve(request, entry):
    resp = web.Response(status=entry["status"], text=entry["body"])
    for k, v in entry["headers"].items():
        if k not in ("X-Cache", "Age", "Content-Length"):
            resp.headers[k] = v
    resp.headers["X-Cache"] = "hit"
    resp.headers["Age"] = str(int(time.time() - entry["stored_at"]))
    return resp


@web.middleware
async def cache_middleware(request, handler):
    """Serves cached copies BEFORE the handler runs; stores after. On the
    vulnerable build the cache key ignores X-Forwarded-* entirely (that's
    the flaw). On the secure build the stored copy is Vary-tagged so header
    variants are never mixed. /reset is never served from nor written to the
    cache."""
    if request.method != "GET" or request.path == "/reset":
        return await handler(request)

    entry = cache_get(request)
    if entry is not None:
        return cache_serve(request, entry)

    resp = await handler(request)
    if app_secure():
        # FIX: vary on the request headers that change the response, so a
        # poisoned X-Forwarded-* variant can never be served to a clean GET.
        resp.headers["Vary"] = "X-Forwarded-Host, X-Forwarded-Scheme"
    cached = cache_store(request, resp)
    if cached is resp:
        resp.headers["X-Cache"] = "miss"
    return resp


# ── The redirect logic (THE SINK) ──────────────────────────────────────────
def build_redirect(request):
    """⚠ VULNERABLE (secure=False): honours both X-Forwarded-Scheme and
    X-Forwarded-Host verbatim.

    • X-Forwarded-Scheme: anything other than `https` triggers a redirect to
      the "correct" HTTPS URL (the app assumes a reverse proxy terminated TLS).
    • X-Forwarded-Host: overrides the redirect target host, so an attacker
      can redirect the victim's browser to ANY host — their exploit server.

    ✓ SAFE (secure=True): only trust these headers if the immediate peer is
    a configured proxy. In this local lab there is no proxy, so both headers
    are ignored and the redirect uses the real `request.host` + `https`
    (scheme isn't driven by the attacker either)."""
    if app_secure():
        return None  # no trusted proxy configured → never build from headers

    xfs = request.headers.get("X-Forwarded-Scheme", "").lower()
    if xfs and xfs != "https":
        host = request.headers.get("X-Forwarded-Host", "") or request.host
        qs = request.query_string
        url = f"https://{host}{request.path}" + (("?" + qs) if qs else "")
        return web.HTTPFound(url)
    return None


# ── Pages ──────────────────────────────────────────────────────────────────
def page(text, status=200):
    return web.Response(text=text, status=status, content_type="text/html")


HOME_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Store</title>
<link rel="stylesheet" href="/resources/css/labs.css">
<script type="text/javascript" src="/resources/js/tracking.js"></script>
</head><body>
<header><h1>Academy Store</h1></header>
<main>
<p>Welcome to the store.</p>
<p><a href="/">Home</a></p>
</main>
</body></html>"""


def tracking_js():
    return "/* academy tracking beacon (not really tracking anything) */\n" \
           "console.log('tracking.js loaded');\n"


SAFE_REDIRECT_HTML = """<!DOCTYPE html>
<html><head><title>Secure</title></head>
<body><h1>Cache-poisoning-safe build</h1>
<p>The Vary header prevents poisoned variants from leaking to clean requests.
X-Forwarded-Host/Scheme are ignored (no trusted proxy configured).</p>
</body></html>"""


# ── Handlers ───────────────────────────────────────────────────────────────
async def home(request):
    return page(HOME_HTML)


async def tracking(request):
    """/resources/js/tracking.js — the poisoned asset. Normal requests get the
    real script; requests with X-Forwarded-Scheme != https get the redirect
    built by build_redirect() (which honours attacker-controlled Host)."""
    redirect = build_redirect(request)
    if redirect is not None:
        return redirect
    return web.Response(text=tracking_js(), content_type="application/javascript",
                        headers={"Cache-Control": "public, max-age=3600"})


async def css(request):
    body = "body{font-family:sans-serif}"
    return web.Response(text=body, content_type="text/css",
                        headers={"Cache-Control": "public, max-age=3600"})


async def reset(request):
    """Flush the cache (useful for re-doing the lab). Never cached itself."""
    CACHE.clear()
    resp = web.HTTPFound("/")
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ── App builder ────────────────────────────────────────────────────────────
_APP_SECURE = {"v": False}


def app_secure():
    return _APP_SECURE["v"]


def build_app(secure):
    _APP_SECURE["v"] = secure
    app = web.Application()
    app.middlewares.append(cache_middleware)
    app.router.add_get("/", home)
    app.router.add_get("/resources/js/tracking.js", tracking)
    app.router.add_get("/resources/css/labs.css", css)
    app.router.add_get("/reset", reset)
    return app