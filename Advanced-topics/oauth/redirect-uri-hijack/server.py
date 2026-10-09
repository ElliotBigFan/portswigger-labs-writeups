#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 Lab: "OAuth account hijacking via redirect_uri"  (PRACTITIONER)

 Three hosts on one port (routed by Host header):
   • blog.lvh.me:4300      — the client application
   • social.lvh.me:4300    — the OAuth provider
   • exploit.lvh.me:4300   — the attacker's exploit server (with access log)

 The flaw (exactly like the lab): the OAuth service accepts ANY value as
 redirect_uri — it is not validated against the client's registered
 whitelist. The attacker sends the victim's browser to
 /auth?...redirect_uri=http://exploit.lvh.me:4300/leak...
 The victim is instantly redirected to the attacker's server with their
 fresh authorization code in the query string. The attacker then feeds that
 code to the blog's /oauth-callback and is logged in as the victim.
═══════════════════════════════════════════════════════════════════════════
"""

import os
import secrets

from aiohttp import web

PORT = int(os.environ.get("PORT", "4000"))
BLOG_HOST = os.environ.get("BLOG_HOST", "blog.lvh.me:4300")
SOCIAL_HOST = os.environ.get("SOCIAL_HOST", "social.lvh.me:4300")
EXPLOIT_HOST = os.environ.get("EXPLOIT_HOST", "exploit.lvh.me:4300")
CLIENT_ID = "lab-blog-client"

BLOG_ORIGIN = f"http://{BLOG_HOST}"
SOCIAL_ORIGIN = f"http://{SOCIAL_HOST}"
EXPLOIT_ORIGIN = f"http://{EXPLOIT_HOST}"

SOCIAL_USERS = {"wiener": {"password": "peter", "fullname": "Peter Wiener"},
                "admin": {"password": "adminpass", "fullname": "Administrator"}}
SOCIAL_SESSIONS = {}   # sid -> username
CODES = {}             # code -> username (the authorizing user!)
BLOG_SESSIONS = {}     # blog sid -> username
ACCESS_LOG = []         # exploit-server access log: (path, query)


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
             .replace(">", "&gt;"))


def page(body):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<style>body{{font-family:Arial;margin:40px}}a{{color:#0d6e93}}</style></head><body>{body}</body></html>"""


# ── blog ───────────────────────────────────────────────────────────────────
async def blog_home(request):
    sid = request.cookies.get("blog_session")
    user = BLOG_SESSIONS.get(sid)
    if user:
        body = (f"<h1>Blog</h1><p>Logged in as <b>{esc(user)}</b>. "
                f"<a href='/logout'>Log out</a></p>"
                + ("<h2>Admin panel</h2><a href='/admin/delete?username=carlos'>Delete carlos</a>"
                   if user == "admin" else ""))
    else:
        body = ("<h1>Blog</h1><p><a href='/social-login'>Log in with social media</a></p>")
    return web.Response(text=page(body), content_type="text/html")


async def social_login(request):
    """Start the OAuth flow (blog → social /auth)."""
    redirect = f"{BLOG_ORIGIN}/oauth-callback"
    q = (f"client_id={CLIENT_ID}&redirect_uri={redirect}"
         f"&response_type=code&scope=openid%20profile%20email")
    return web.HTTPFound(f"{SOCIAL_ORIGIN}/auth?{q}")


async def oauth_callback(request):
    """The blog's OAuth callback — exchanges ?code=... for a login session."""
    code = request.query.get("code", "")
    user = CODES.pop(code, None)
    if not user:
        return web.Response(status=400, text="invalid code")
    sid = secrets.token_hex(16)
    BLOG_SESSIONS[sid] = user
    resp = web.HTTPFound("/")
    resp.set_cookie("blog_session", sid, httponly=True)
    return resp


async def blog_logout(request):
    resp = web.HTTPFound("/")
    resp.del_cookie("blog_session")
    return resp


async def admin_delete(request):
    sid = request.cookies.get("blog_session")
    user = BLOG_SESSIONS.get(sid)
    if user != "admin":
        return web.Response(status=403, text="admin only")
    return web.Response(text=page("<h2>Admin panel</h2><p>carlos deleted!</p>"
                                  "<p>Congratulations, you solved the lab!</p>"),
                         content_type="text/html")


# ── social network (OAuth provider) ────────────────────────────────────────
async def social_auth(request):
    """Authorization endpoint.

    ⚠ VULNERABLE: redirect_uri is NOT validated against any whitelist —
    any value is accepted and used verbatim in the 302 Location."""
    redirect_uri = request.query.get("redirect_uri", "")
    client_id = request.query.get("client_id", "")
    sid = request.cookies.get("social_session")
    user = SOCIAL_SESSIONS.get(sid)
    if not user:
        return web.Response(text=social_login_form(redirect_uri, client_id),
                            content_type="text/html")
    code = secrets.token_hex(16)
    CODES[code] = user
    sep = "&" if "?" in redirect_uri else "?"
    return web.HTTPFound(f"{redirect_uri}{sep}code={code}")


def social_login_form(redirect_uri, client_id):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"></head><body>
<h2>Social log in</h2>
<form method="POST" action="/social-login-do">
<input type="hidden" name="redirect_uri" value="{esc(redirect_uri)}">
<input type="hidden" name="client_id" value="{esc(client_id)}">
<label>Username</label><input name="username" value="wiener">
<label>Password</label><input type="password" name="password" value="peter">
<button>Log in</button></form></body></html>"""


async def social_login_do(request):
    data = await request.post()
    u, p = data.get("username", ""), data.get("password", "")
    if SOCIAL_USERS.get(u, {}).get("password") == p:
        sid = secrets.token_hex(16)
        SOCIAL_SESSIONS[sid] = u
        q = (f"client_id={data.get('client_id','')}&redirect_uri={data.get('redirect_uri','')}"
             f"&response_type=code&scope=openid%20profile%20email")
        resp = web.HTTPFound(f"/auth?{q}")
        resp.set_cookie("social_session", sid, httponly=True)
        return resp
    return web.Response(status=401, text="invalid social credentials")


# ── exploit server ─────────────────────────────────────────────────────────
async def exploit_index(request):
    return web.Response(text=page("<h1>Exploit server</h1>"
                                  "<p>GET /exploit → the iframe delivered to the victim.</p>"
                                  "<p>GET /log → the access log.</p>"),
                         content_type="text/html")


async def exploit_hit(request):
    """Every request here lands in the access log (with its query string) —
    this is where the victim's authorization code leaks."""
    ACCESS_LOG.append(f"{request.path_qs}")
    return web.Response(text="Hello world!", content_type="text/html")


async def exploit_log(request):
    entries = "".join(f"<li>{esc(e)}</li>" for e in ACCESS_LOG)
    return web.Response(text=page(f"<h1>Access log</h1><ul>{entries}</ul>"),
                         content_type="text/html")


def build_app():
    app = web.Application()
    # blog
    app.router.add_get("/", blog_home)
    app.router.add_get("/social-login", social_login)
    app.router.add_get("/oauth-callback", oauth_callback)
    app.router.add_get("/logout", blog_logout)
    app.router.add_get("/admin/delete", admin_delete)
    # social
    app.router.add_get("/auth", social_auth)
    app.router.add_post("/social-login-do", social_login_do)
    # exploit server (any path lands in the log)
    app.router.add_get("/exploit", exploit_hit)
    app.router.add_get("/log", exploit_log)
    app.router.add_get("/leak", exploit_hit)
    return app


def main():
    print(f"[lab] blog: {BLOG_ORIGIN}  social: {SOCIAL_ORIGIN}  exploit: {EXPLOIT_ORIGIN}")
    web.run_app(build_app(), host="0.0.0.0", port=PORT, print=None)


if __name__ == "__main__":
    main()