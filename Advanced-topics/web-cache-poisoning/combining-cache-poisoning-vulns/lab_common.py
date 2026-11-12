#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
  Shared implementation for the white-box reimplementation of
  PortSwigger Web Security Academy — Lab: "Combining web cache poisoning
  vulnerabilities"  (EXPERT)

  Two entry points build the same app with one behaviour flag:
    • server.py          → build_app(secure=False)   (VULNERABLE)
    • secure_server.py   → build_app(secure=True)    (FIXED)

  THE VULNERABILITY IN ONE SENTENCE
    The app (1) honours the attacker-controlled X-Forwarded-Host header to
    import the translations JSON from an arbitrary host, (2) honours
    X-Original-URL to override the request path (so a backslash path
    /setlang\\es yields a *cacheable* 302 redirect to /setlang/es), and
    (3) the in-process cache keys ONLY on the URL (path + query) — headers
    are not part of the key. Chaining (1)+(2) against the two cached pages
    (/?localized=1 and /) poisons the victim into a Spanish page whose
    translation JSON carries a DOM-XSS payload → alert(document.cookie).

  The fix (secure_server.py): X-Forwarded-Host / X-Original-URL are only
  honoured from trusted proxies (none in this lab → ignored), the cache
  adds `Vary: X-Forwarded-Host, X-Original-URL`, and the backslash
  normalisation redirect is emitted with Cache-Control: no-store.
═══════════════════════════════════════════════════════════════════════════
"""

import hashlib
import json
import os
import time
import urllib.request

from aiohttp import web

# ── Runtime configuration ──────────────────────────────────────────────────
LAB_ID = os.environ.get("LAB_ID", "academy")
PORT = int(os.environ.get("PORT", "6800"))
MAIN_HOST = f"{LAB_ID}.lvh.me"
CACHE_TTL = int(os.environ.get("CACHE_TTL", "120"))  # seconds

# The "exploit server" origin that X-Forwarded-Host can point at.  In the
# local lab this is a second aiohttp app (exploit_server.py) on EXPLOIT_PORT.
EXPLOIT_PORT = int(os.environ.get("EXPLOIT_PORT", "6802"))
EXPLOIT_HOST = f"localhost:{EXPLOIT_PORT}"

# ── In-process cache ───────────────────────────────────────────────────────
# key = path + "?" + query  →  (status, headers, body_utf8, stored_at)
# Header variants are NOT part of the cache key — that is exactly what makes
# the lab solvable (a CDN that keys purely on the URL).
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
    never no-store)."""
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


_APP_SECURE = {"v": False}


def app_secure():
    return _APP_SECURE["v"]


@web.middleware
async def cache_middleware(request, handler):
    """Serves cached copies BEFORE the handler runs; stores after.
    /reset is never cached. On the secure build the stored copy is Vary-tagged."""
    if request.method != "GET" or request.path == "/reset":
        return await handler(request)

    entry = cache_get(request)
    if entry is not None:
        return cache_serve(request, entry)

    resp = await handler(request)
    if app_secure():
        # FIX: vary on the headers that change the response, so a poisoned
        # X-Forwarded-* / X-Original-URL variant can never be served to a
        # clean GET.
        resp.headers["Vary"] = "X-Forwarded-Host, X-Original-URL, Cookie"
    cached = cache_store(request, resp)
    if cached is resp:
        resp.headers["X-Cache"] = "miss"
    return resp


# ── Helpers ────────────────────────────────────────────────────────────────
def page(text, status=200):
    return web.Response(text=text, status=status, content_type="text/html")


def get_lang(request):
    """lang cookie wins; otherwise the ?lang= query param; default en."""
    cookie = request.cookies.get("lang")
    if cookie:
        return cookie
    return request.query.get("lang", "en")


def setlang_cookie(lang):
    return f"lang={lang}; Path=/; HttpOnly"


def fetch_remote_json(host, path):
    """Server-side fetch of the translations JSON from `host` (this is the
    sink: X-Forwarded-Host controls `host`).  Returns (ok, text)."""
    url = f"http://{host}{path}"
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return True, r.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return False, f'{{"error": "fetch failed: {e}"}}'


# ── Pages ──────────────────────────────────────────────────────────────────
# The home page mirrors the real lab: it loads /resources/json/translations.json
# via a <script> that calls initTranslations(), and for non-English languages
# initTranslations() injects translation values with innerHTML → DOM-XSS.
HOME_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Academy Blog</title>
<script>
// initTranslations(): mirrors the real lab's vulnerable DOM sink.
// For every language EXCEPT English it writes translation values with
// innerHTML — a translation value containing HTML executes → DOM-XSS.
var translations = null;
function initTranslations(t) {
  translations = t;
  var lang = (document.cookie.match(/lang=([^;]+)/) || [,'en'])[1];
  var node = document.getElementById('ui');
  if (!node) return;
  if (lang === 'en') {
    // English is rendered with textContent — safe.
    node.textContent = 'Welcome';
  } else {
    // VULNERABLE: innerHTML with attacker-controlled translation value.
    var tr = (t[lang] && t[lang].translations) || {};
    var html = '';
    for (var k in tr) { html += '<a href="#">' + tr[k] + '</a> '; }
    node.innerHTML = html;
  }
}
</script>
<script src="/resources/json/translations.json"></script>
</head><body>
<header><h1>Academy Blog</h1>
<nav><a href="/">Home</a> | <a href="/setlang/en">English</a> | <a href="/setlang/es">Espanol</a></nav>
</header>
<main><div id="ui">Welcome</div></main>
</body></html>"""

REAL_TRANSLATIONS = {
    "en": {"name": "English"},
    "es": {
        "name": "español",
        "translations": {
            "Return to list": "Volver a la lista",
            "View details": "Ver detalles",
            "Description:": "Descripción",
        },
    },
}


# ── Handlers ───────────────────────────────────────────────────────────────
async def home(request):
    """GET /  and  GET /?localized=1

    • X-Original-URL (vuln only) overrides the path.  A backslash path
      like /setlang\\es is normalised by the server into a 302 → /setlang/es.
      That 302 has NO Set-Cookie → it is cacheable → poisonable.
    • The page embeds translations.json inline (fetched server-side).  With
      X-Forwarded-Host (vuln only) the JSON is imported from the attacker
      host instead of the real file.
    """
    path = request.path
    xou = request.headers.get("X-Original-URL")
    if xou and not app_secure():
        path = xou

    # Backslash normalisation: /setlang\es → 302 /setlang/es  (cacheable,
    # because the 302 itself carries no Set-Cookie).
    if "\\" in path:
        norm = path.replace("\\", "/")
        resp = web.HTTPFound(norm)
        if app_secure():
            resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Cache"] = "miss"
        return resp

    lang = get_lang(request)

    # /setlang/<lang> sets the lang cookie server-side and redirects to
    # /?localized=1.  The Set-Cookie makes THIS response uncacheable — which
    # is exactly why the attacker uses the backslash 302 instead.
    if path.startswith("/setlang/"):
        newlang = path.split("/")[-1] or "en"
        resp = web.HTTPFound("/?localized=1")
        resp.set_cookie("lang", newlang, path="/", httponly=True)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Cache"] = "miss"
        return resp

    # Import translations JSON.  VULN: X-Forwarded-Host controls the host.
    xfh = request.headers.get("X-Forwarded-Host")
    if xfh and not app_secure():
        ok, translations_text = fetch_remote_json(xfh, "/resources/json/translations.json")
    else:
        ok, translations_text = True, json.dumps(REAL_TRANSLATIONS)
    if not ok:
        translations_text = json.dumps({"error": "not found"})

    # The home page inlines the translations and calls initTranslations().
    html = HOME_HTML.replace(
        '<script src="/resources/json/translations.json"></script>',
        "<script>initTranslations(" + translations_text + ");</script>",
    )
    resp = page(html)
    # Only /?localized=1 (and /) are cacheable pages; the lab poisons these.
    resp.headers["Cache-Control"] = "public, max-age=120"
    return resp


async def translations_static(request):
    """The real /resources/json/translations.json file (safe fallback)."""
    return web.Response(
        text=json.dumps(REAL_TRANSLATIONS),
        content_type="application/json",
        headers={"Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=3600"},
    )


async def reset(request):
    CACHE.clear()
    resp = web.HTTPFound("/")
    resp.headers["Cache-Control"] = "no-store"
    return resp


async def my_account(request):
    sid = request.cookies.get("session", "")
    user = SESSIONS.get(sid, "anonymous")
    return page(f"<!DOCTYPE html><html><body><h1>My Account</h1>"
                f"<p>user: {user}</p><p>cookie: session={sid}</p></body></html>")


async def login(request):
    """POST /login  username=wiener&password=peter  → sets session cookie."""
    data = await request.post()
    username = data.get("username", "wiener")
    password = data.get("password", "peter")
    sid = hashlib.md5(f"{username}:{password}:{time.time()}".encode()).hexdigest()
    SESSIONS[sid] = username
    resp = web.HTTPFound("/my-account")
    resp.set_cookie("session", sid, path="/", httponly=True)
    resp.headers["Cache-Control"] = "no-store"
    return resp


SESSIONS = {}


# ── App builder ────────────────────────────────────────────────────────────
def build_app(secure):
    _APP_SECURE["v"] = secure
    app = web.Application()
    app.middlewares.append(cache_middleware)
    app.router.add_get("/", home)
    app.router.add_get("/my-account", my_account)
    app.router.add_post("/login", login)
    app.router.add_get("/resources/json/translations.json", translations_static)
    app.router.add_get("/reset", reset)
    # catch-all so /setlang\es etc. route into `home` via X-Original-URL too
    app.router.add_get("/{tail:.*}", home)
    return app
