#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 Lab: "Forced OAuth profile linking"  (PRACTITIONER) — server for BOTH sites.

   • Blog site      : blog.lvh.me:4200   (client application, accounts)
   • Social media   : social.lvh.me:4200 (the OAuth provider)

 The flaw (exactly like the lab):
   The blog's "Attach a social profile" flow starts at GET /auth?... and
   ends with the OAuth redirect to GET /oauth-linking?code=...  WITHOUT a
   `state` parameter. If the attacker can get a code issued for THEIR social
   account and then make the victim's browser visit
   /oauth-linking?code=ATTACKERS-CODE, the victim's blog account is linked
   to the attacker's social profile. The attacker then logs in "with social
   media" — using their own profile — and lands in the victim's account.
═══════════════════════════════════════════════════════════════════════════
"""

import os
import secrets

from aiohttp import web

PORT = int(os.environ.get("PORT", "4000"))
BLOG_HOST = os.environ.get("BLOG_HOST", "blog.lvh.me:4200")
SOCIAL_HOST = os.environ.get("SOCIAL_HOST", "social.lvh.me:4200")

BLOG_ORIGIN = f"http://{BLOG_HOST}"
SOCIAL_ORIGIN = f"http://{SOCIAL_HOST}"
CLIENT_ID = "lab-blog-client"

# ── stores ─────────────────────────────────────────────────────────────────
BLOG_USERS = {"wiener": {"password": "peter"}, "admin": {"password": "adminpass"}}
SOCIAL_USERS = {"peter.wiener": {"password": "hotdog",
                                 "fullname": "Peter Wiener",
                                 "email": "peter.wiener@social.net"}}
BLOG_SESSIONS = {}    # blog_sid -> username
SOCIAL_SESSIONS = {}  # social_sid -> username
CODES = {}            # code -> {social_user, client_id, redirect_uri}
SOCIAL_OF = {}        # blog username -> linked social username (display)
OWNER_OF = {}         # social username -> OWNING blog account (one owner!)


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
             .replace(">", "&gt;"))


# ── blog ───────────────────────────────────────────────────────────────────
async def blog_home(request):
    sid = request.cookies.get("blog_session")
    user = BLOG_SESSIONS.get(sid)
    if user:
        linked = SOCIAL_OF.get(user)
        linked_html = (f"<p>Social profile linked: <b>{esc(linked)}</b></p>"
                       f"<p><a href='/social-login'>Log in with social media</a></p>"
                       if linked else
                       f"<p><a href='/attach-social'>Attach a social profile</a></p>")
        body = f"""<h1>Blog</h1><p>Logged in as <b>{esc(user)}</b>.
<a href='/logout'>Log out</a></p>{linked_html}
{'<h2>Admin panel</h2><p><a href="/admin/delete?username=carlos">Delete carlos</a></p>' if user == 'admin' else ''}"""
    else:
        body = """<h1>Blog</h1><p><a href="/login">Log in</a></p>"""
    return web.Response(text=page(body), content_type="text/html")


def page(body):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<style>body{{font-family:Arial;margin:40px}}a{{color:#0d6e93}}</style></head><body>{body}</body></html>"""


async def blog_login_page(request):
    body = """<h2>Log in</h2>
<form method="POST" action="/login"><label>Username</label><input name="username">
<label>Password</label><input type="password" name="password"><button>Log in</button></form>
<p><a href="/social-login">Log in with social media</a></p>"""
    return web.Response(text=page(body), content_type="text/html")


async def blog_login_post(request):
    data = await request.post()
    u, p = data.get("username", ""), data.get("password", "")
    if BLOG_USERS.get(u, {}).get("password") == p:
        sid = secrets.token_hex(16)
        BLOG_SESSIONS[sid] = u
        resp = web.HTTPFound("/")
        resp.set_cookie("blog_session", sid, httponly=True)
        return resp
    return web.HTTPFound("/login")


async def blog_logout(request):
    resp = web.HTTPFound("/")
    resp.del_cookie("blog_session")
    return resp


async def attach_social(request):
    """Start the OAuth flow to attach a social profile to the logged-in blog
    account. ⚠ NO state parameter — the CSRF hole."""
    sid = request.cookies.get("blog_session")
    if not sid or sid not in BLOG_SESSIONS:
        return web.HTTPFound("/login")
    redirect = f"{BLOG_ORIGIN}/oauth-linking"
    q = (f"client_id={CLIENT_ID}&redirect_uri={redirect}"
         f"&response_type=code&scope=openid%20profile%20email")
    return web.HTTPFound(f"{SOCIAL_ORIGIN}/auth?{q}")


async def oauth_linking(request):
    """OAuth callback that links the SOCIAL account (identified by the code)
    to the CURRENTLY LOGGED-IN blog account.

    ⚠ VULNERABLE: no state validation — anyone with a valid code for ANY
    social account can attach it to their own session's account... and more
    importantly, the victim's browser can be made to hit this endpoint with
    the ATTACKER's code (the classic forced-profile-linking CSRF).
    """
    sid = request.cookies.get("blog_session")
    blog_user = BLOG_SESSIONS.get(sid)
    if not blog_user:
        return web.Response(status=403, text="not logged in")
    code = request.query.get("code", "")
    entry = CODES.get(code)
    if not entry:
        return web.Response(status=400, text="invalid code")
    CODES.pop(code)  # single use
    SOCIAL_OF[blog_user] = entry["social_user"]    # display link
    OWNER_OF[entry["social_user"]] = blog_user      # ⚠ the profile now OWNS this account
    return web.HTTPFound("/")


async def social_login(request):
    """'Log in with social media' — starts the OAuth flow against the social
    network; the callback (/social-callback) signs the user in to whatever
    blog account OWNS the social profile that the code was issued for."""
    redirect = f"{BLOG_ORIGIN}/social-callback"
    q = (f"client_id={CLIENT_ID}&redirect_uri={redirect}"
         f"&response_type=code&scope=openid%20profile%20email")
    return web.HTTPFound(f"{SOCIAL_ORIGIN}/auth?{q}")


async def social_callback(request):
    """OAuth callback for 'Log in with social media'."""
    code = request.query.get("code", "")
    entry = CODES.pop(code, None)
    if not entry:
        return web.Response(status=400, text="invalid code")
    social_user = entry["social_user"]
    owner = OWNER_OF.get(social_user)
    if not owner:
        return web.Response(status=403, text="no blog account linked to this profile")
    newsid = secrets.token_hex(16)
    BLOG_SESSIONS[newsid] = owner
    resp = web.HTTPFound("/")
    resp.set_cookie("blog_session", newsid, httponly=True)
    return resp


async def admin_delete(request):
    sid = request.cookies.get("blog_session")
    user = BLOG_SESSIONS.get(sid)
    if user != "admin":
        return web.Response(status=403, text="admin only")
    return web.Response(text=page("<h2>Admin panel</h2><p>carlos deleted!</p>"
                                  "<p>Congratulations, you solved the lab!</p>"),
                         content_type="text/html")


# ── social media (OAuth provider) ──────────────────────────────────────────
async def social_auth(request):
    """Authorization endpoint of the social network."""
    redirect_uri = request.query.get("redirect_uri", "")
    client_id = request.query.get("client_id", "")
    sid = request.cookies.get("social_session")
    social_user = SOCIAL_SESSIONS.get(sid)
    if not social_user:
        return web.Response(text=social_login_page(redirect_uri, client_id),
                             content_type="text/html")
    code = secrets.token_hex(16)
    CODES[code] = {"social_user": social_user, "client_id": client_id,
                   "redirect_uri": redirect_uri}
    sep = "&" if "?" in redirect_uri else "?"
    return web.HTTPFound(f"{redirect_uri}{sep}code={code}")


def social_login_page(redirect_uri, client_id):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"></head><body>
<h2>Social media log in</h2>
<form method="POST" action="/social-login-do">
<input type="hidden" name="redirect_uri" value="{esc(redirect_uri)}">
<input type="hidden" name="client_id" value="{esc(client_id)}">
<label>Username</label><input name="username" value="peter.wiener">
<label>Password</label><input type="password" name="password" value="hotdog">
<button>Log in</button></form></body></html>"""


async def social_login_do(request):
    data = await request.post()
    u, p = data.get("username", ""), data.get("password", "")
    if SOCIAL_USERS.get(u, {}).get("password") == p:
        sid = secrets.token_hex(16)
        SOCIAL_SESSIONS[sid] = u
        redirect_uri = data.get("redirect_uri", "")
        client_id = data.get("client_id", "")
        q = (f"client_id={client_id}&redirect_uri={redirect_uri}"
             f"&response_type=code&scope=openid%20profile%20email")
        resp = web.HTTPFound(f"/auth?{q}")
        resp.set_cookie("social_session", sid, httponly=True)
        return resp
    return web.Response(status=401, text="invalid social credentials")


def build_app():
    app = web.Application()
    # blog
    app.router.add_get("/", blog_home)
    app.router.add_get("/login", blog_login_page)
    app.router.add_post("/login", blog_login_post)
    app.router.add_get("/logout", blog_logout)
    app.router.add_get("/attach-social", attach_social)
    app.router.add_get("/oauth-linking", oauth_linking)     # ⚠ no state check
    app.router.add_get("/social-login", social_login)
    app.router.add_get("/social-callback", social_callback)
    app.router.add_get("/admin/delete", admin_delete)
    # social network
    app.router.add_get("/auth", social_auth)
    app.router.add_post("/social-login-do", social_login_do)
    return app


def main():
    print(f"[lab] blog: {BLOG_ORIGIN}   social: {SOCIAL_ORIGIN}")
    print("[lab] accounts: blog wiener:peter / social peter.wiener:hotdog")
    web.run_app(build_app(), host="0.0.0.0", port=PORT, print=None)


if __name__ == "__main__":
    main()