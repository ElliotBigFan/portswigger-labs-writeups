#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 Shared OAuth/OIDC server for the four OAuth labs (the "social media" IdP).

 PortSwigger Web Security Academy
 Labs: OAuth authentication / OpenID Connect (PRACTITIONER)

 One aiohttp process serves BOTH virtual hosts on ONE port, routed by the
 Host header (like the real academy, where the blog and the OAuth service
 are different sites):

   • Blog site        : blog.lvh.me:4000      (the client application)
   • OAuth provider   : oauth.lvh.me:4000     (the authorization server)

 OpenID-Connect style flow (authorization code / implicit):
   GET  /auth               → authorization endpoint (user consent)
   GET  /me                 → userinfo endpoint (Bearer token)
   POST /token              → token endpoint
   GET  /.well-known/openid-configuration → OIDC discovery document
   POST /reg                → OIDC dynamic client registration ⚠ unauthenticated
   GET  /client/<id>/logo   → fetches the client's logo_uri ⚠ SSRF SINK

 State for each lab is kept in the module-level tables below. The vulnerable
 behaviours are enabled per-lab via the LAB_MODE environment variable:

   LAB_MODE=ssrf_registration   → /reg accepts logo_uri and /client/<id>/logo
                                  fetches it server-side (SSRF).
   (the other three labs run their own blog-app process; see their server.py)
═══════════════════════════════════════════════════════════════════════════
"""

import os
import secrets
import urllib.request

from aiohttp import web

PORT = int(os.environ.get("PORT", "4000"))
BLOG_HOST = os.environ.get("BLOG_HOST", "blog.lvh.me:4000")
OAUTH_HOST = os.environ.get("OAUTH_HOST", "oauth.lvh.me:4000")
BLOG_ORIGIN = f"http://{BLOG_HOST}"
OAUTH_ORIGIN = f"http://{OAUTH_HOST}"

# Cloud "metadata" the SSRF lab steals — served on the fake link-local host.
SECRET_ACCESS_KEY = os.environ.get("SECRET_ACCESS_KEY", "AKID0123456789SECRETPOLICY")

# ── in-memory stores ────────────────────────────────────────────────────────
USERS = {
    "wiener": {"password": "peter", "fullname": "Peter Wiener",
               "email": "wiener@lab.net", "username": "wiener"},
    "administrator": {"password": "admin", "fullname": "Administrator",
                      "email": "admin@lab.net", "username": "administrator"},
}
SESSIONS = {}          # oauth session id -> username
AUTH_CODES = {}        # code -> {user, client_id, redirect_uri}
ACCESS_TOKENS = {}      # token -> username
CLIENTS = {}           # client_id -> {redirect_uris, logo_uri, ...}

BLOG_SESSIONS = {}     # blog session id -> username


def new_session(user):
    sid = secrets.token_hex(16)
    SESSIONS[sid] = user
    return sid


def is_oauth(request):
    return request.host.startswith("oauth")


# ────────────────────────────────────────────────────────────────────────────
# OAuth service endpoints (oauth.lvh.me)
# ────────────────────────────────────────────────────────────────────────────
async def openid_configuration(request):
    return web.json_response({
        "issuer": OAUTH_ORIGIN,
        "authorization_endpoint": f"{OAUTH_ORIGIN}/auth",
        "token_endpoint": f"{OAUTH_ORIGIN}/token",
        "userinfo_endpoint": f"{OAUTH_ORIGIN}/me",
        "registration_endpoint": f"{OAUTH_ORIGIN}/reg",   # ← dynamic registration
        "jwks_uri": f"{OAUTH_ORIGIN}/jwks.json",
        "response_types_supported": ["code", "token"],
        "scopes_supported": ["openid", "profile", "email"],
    })


async def reg(request):
    """⚠ OIDC dynamic client registration — NO authentication required.

    Accepts (among others) the `logo_uri` property verbatim, exactly like the
    lab's OAuth service. The registration response returns a fresh client_id."""
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "invalid_client_metadata"}, status=400)
    client_id = secrets.token_hex(8)
    CLIENTS[client_id] = {
        "client_id": client_id,
        "client_secret": secrets.token_hex(16),
        "redirect_uris": data.get("redirect_uris", []),
        "logo_uri": data.get("logo_uri"),       # ⚠ attacker-controlled URL
        "client_name": data.get("client_name", "My application"),
        "token_endpoint_auth_method": "none",
    }
    return web.json_response(CLIENTS[client_id], status=201)


async def client_logo(request):
    """GET /client/<client_id>/logo — serves the client's logo.

    ⚠ SSRF SINK: the OAuth service fetches logo_uri SERVER-SIDE and streams
    whatever it receives back to the caller. Any URL is allowed, including
    http://169.254.169.254/... (the lab's fake cloud metadata host).
    """
    import asyncio
    client_id = request.match_info["client_id"]
    client = CLIENTS.get(client_id)
    if not client:
        return web.Response(status=404, text="no such client")
    logo_uri = client.get("logo_uri")
    if not logo_uri:
        return web.Response(status=404, text="client has no logo_uri")

    # resolve lab hostnames INSIDE the container (server listens on :4000,
    # regardless of the published host port)
    fetch_url = logo_uri
    for host in (BLOG_HOST, OAUTH_HOST):
        if host in logo_uri:
            fetch_url = logo_uri.replace(f"http://{host}", "http://127.0.0.1:4000")
            break
    if logo_uri.startswith("http://169.254.169.254"):
        fetch_url = "http://127.0.0.1:4000" + logo_uri[len("http://169.254.169.254"):]

    # fetch in a worker thread so the blocking urlopen can't stall the loop
    def _fetch():
        try:
            with urllib.request.urlopen(fetch_url, timeout=5) as r:
                return r.read(), r.headers.get("Content-Type", "application/octet-stream"), None
        except Exception as e:  # noqa: BLE001
            return None, None, e
    body, ctype, err = await asyncio.get_running_loop().run_in_executor(None, _fetch)
    if err is not None:
        print(f"[ssrf] fetch {fetch_url!r} failed: {err}")
        return web.Response(status=502, text=f"logo fetch failed: {err}")
    return web.Response(status=200, body=body, headers={"Content-Type": ctype})


async def metadata(request):
    """The fake cloud instance-metadata endpoint the SSRF lab targets."""
    return web.json_response({
        "Code": "Success",
        "LastUpdated": "2026-01-01T00:00:00Z",
        "Type": "AWS-HMAC",
        "AccessKeyId": "ASIAEXAMPLEKEYID00",
        "SecretAccessKey": SECRET_ACCESS_KEY,   # ← the lab's goal
        "Token": "aws-example-session-token",
    })


async def auth(request):
    """Authorization endpoint. Consent page → 302 redirect_uri (+code/token)."""
    client_id = request.query.get("client_id", "")
    redirect_uri = request.query.get("redirect_uri", "")
    response_type = request.query.get("response_type", "code")
    scope = request.query.get("scope", "openid profile email")
    state = request.query.get("state", "")

    client = CLIENTS.get(client_id)
    if not client:
        return web.Response(status=400, text="invalid client_id")

    # user already has an OAuth session (like the lab: "instant" consent)
    sid = request.cookies.get("oauth_session")
    user = SESSIONS.get(sid)
    if not user:
        # show the login/consent form (no CSRF/state here — matches the lab)
        return web.Response(text=consent_page(client_id, redirect_uri,
                                              response_type, scope, state),
                             content_type="text/html")

    # issue code / token and redirect
    sep = "&" if "?" in redirect_uri else "?"
    if response_type == "token":
        token = secrets.token_hex(16)
        ACCESS_TOKENS[token] = user
        frag = f"access_token={token}&token_type=Bearer&expires_in=3600&scope={scope}"
        return web.HTTPFound(f"{redirect_uri}#{frag}")
    code = secrets.token_hex(16)
    AUTH_CODES[code] = {"user": user, "client_id": client_id,
                        "redirect_uri": redirect_uri}
    extra = f"&state={state}" if state else ""
    return web.HTTPFound(f"{redirect_uri}{sep}code={code}{extra}")


def consent_page(client_id, redirect_uri, response_type, scope, state):
    hidden = (f'<input type="hidden" name="redirect_uri" value="{redirect_uri}">'
              f'<input type="hidden" name="response_type" value="{response_type}">'
              f'<input type="hidden" name="scope" value="{scope}">'
              f'<input type="hidden" name="state" value="{state}">')
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>OAuth</title>
<style>body{{font-family:Arial;background:#f4f4f4}}.box{{max-width:420px;margin:60px auto;background:#fff;padding:24px;border:1px solid #ddd}}
input{{display:block;width:95%;margin:8px 0;padding:8px}}button{{padding:10px 18px;border:0;background:#0d6e93;color:#fff;cursor:pointer}}</style>
</head><body><div class="box"><h2>Sign in</h2>
<img src="/client/{client_id}/logo" alt="app logo">
<form method="POST" action="/login">{hidden}
<label>Username</label><input name="username" value="wiener">
<label>Password</label><input type="password" name="password" value="peter">
<button>Log in</button></form></div></body></html>"""


async def oauth_login(request):
    data = await request.post()
    u = data.get("username", "")
    p = data.get("password", "")
    if USERS.get(u, {}).get("password") != p:
        return web.Response(status=401, text="invalid credentials")
    sid = new_session(u)
    # back to /auth with the original params
    q = urllib.parse.urlencode({
        "client_id": data.get("client_id", ""),
    })
    redirect_uri = data["redirect_uri"]
    sep = "&" if "?" in redirect_uri else "?"
    response = web.HTTPFound(
        f"/auth?client_id={data.get('client_id','')}&redirect_uri={redirect_uri}"
        f"&response_type={data.get('response_type','code')}"
        f"&scope={data.get('scope','openid profile email')}")
    response.set_cookie("oauth_session", sid, httponly=True)
    return response


async def token(request):
    """Token endpoint (unused by the lab solutions but part of the flow)."""
    data = await request.post()
    code = data.get("code", "")
    entry = AUTH_CODES.pop(code, None)
    if not entry:
        return web.json_response({"error": "invalid_grant"}, status=400)
    token = secrets.token_hex(16)
    ACCESS_TOKENS[token] = entry["user"]
    return web.json_response({
        "access_token": token, "token_type": "Bearer", "expires_in": 3600})


async def me(request):
    """Userinfo endpoint — requires Authorization: Bearer <token>."""
    authz = request.headers.get("Authorization", "")
    if not authz.startswith("Bearer "):
        return web.json_response({"error": "invalid_token"}, status=401)
    token = authz[len("Bearer "):]
    user = ACCESS_TOKENS.get(token)
    if not user:
        return web.json_response({"error": "invalid_token"}, status=401)
    u = USERS[user]
    return web.json_response({
        "sub": user, "username": user, "fullname": u["fullname"],
        "email": u["email"],
        # the "stolen" trophy the lab asks you to submit:
        "apikey": f"APIKEY-{user}-{secrets.token_hex(6)}",
    })


# ────────────────────────────────────────────────────────────────────────────
# Blog application (blog.lvh.me) — same process, different Host
# ────────────────────────────────────────────────────────────────────────────
async def blog_home(request):
    sid = request.cookies.get("blog_session")
    user = BLOG_SESSIONS.get(sid)
    hello = f"<p>Logged in as <b>{user}</b>. <a href='/logout'>Log out</a></p>" if user else "<p><a href='/login'>Log in</a></p>"
    return web.Response(text=f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<style>body{{font-family:Arial;background:#fff;margin:40px}}a{{color:#0d6e93}}</style></head><body>
<h1>Blog</h1>{hello}<p>Welcome to the blog.</p></body></html>""",
                             content_type="text/html")


async def blog_login_page(request):
    return web.Response(text="""<!DOCTYPE html><html><head><meta charset="utf-8"></head><body>
<h2>Log in</h2><form method="POST" action="/login"><label>Username</label><input name="username"><label>Password</label><input type="password" name="password"><button>Log in</button></form>
<p><a href="/social-login">Log in with social media</a></p></body></html>""",
                             content_type="text/html")


async def blog_login_post(request):
    data = await request.post()
    u = data.get("username", "")
    p = data.get("password", "")
    if USERS.get(u, {}).get("password") != p:
        return web.HTTPFound("/login")
    sid = secrets.token_hex(16)
    BLOG_SESSIONS[sid] = u
    resp = web.HTTPFound("/")
    resp.set_cookie("blog_session", sid, httponly=True)
    return resp


async def blog_logout(request):
    resp = web.HTTPFound("/")
    resp.del_cookie("blog_session")
    return resp


async def blog_submit_apikey(request):
    """The lab's 'Submit solution' endpoint — accepts the stolen access key."""
    data = await request.post()
    key = data.get("answer", "")
    if key == SECRET_ACCESS_KEY:
        return web.Response(text="<h1>Congratulations, you solved the lab!</h1>",
                             content_type="text/html")
    return web.Response(text=f"<p>Incorrect key.</p>", content_type="text/html")


def build_app():
    app = web.Application()
    # OAuth service
    app.router.add_get("/.well-known/openid-configuration", openid_configuration)
    app.router.add_post("/reg", reg)
    app.router.add_get("/client/{client_id}/logo", client_logo)
    app.router.add_get("/latest/meta-data/iam/security-credentials/admin/", metadata)
    app.router.add_get("/auth", auth)
    app.router.add_post("/login", oauth_login)
    app.router.add_post("/token", token)
    app.router.add_get("/me", me)
    # Blog site
    app.router.add_get("/", blog_home)
    app.router.add_get("/login", blog_login_page)
    app.router.add_post("/login", blog_login_post)
    app.router.add_get("/logout", blog_logout)
    app.router.add_post("/submit-solution", blog_submit_apikey)
    return app


def main():
    import urllib.parse  # noqa: F401  (used in oauth_login)
    print(f"[oauth+blog] oauth service: {OAUTH_ORIGIN}   blog: {BLOG_ORIGIN}")
    print(f"[oauth+blog] SSRF target: /latest/meta-data/iam/security-credentials/admin/")
    print(f"[oauth+blog] secret access key: {SECRET_ACCESS_KEY}")
    web.run_app(build_app(), host="0.0.0.0", port=PORT, print=None)


if __name__ == "__main__":
    main()