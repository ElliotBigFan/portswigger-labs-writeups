#!/usr/bin/env python3
"""White-box recreations of two PortSwigger Authentication labs."""

import html
import json
import os
import secrets
import time

from aiohttp import web

MODE = os.environ.get("AUTH_MODE", "multiple-credentials")
PORT = int(os.environ.get("PORT", "3000"))
MFA_CODE = os.environ.get("MFA_CODE", "0427")

USERS = {
    "carlos": {"username": "carlos", "password": "michael", "email": "carlos@example.com"},
    "wiener": {"username": "wiener", "password": "peter", "email": "wiener@example.com"},
}
SESSIONS = {}
PREAUTH = {}
FAILED = {}
STATE = {"solved": False}


def layout(title, body, script=""):
    solved_banner = ""
    if STATE["solved"]:
        solved_banner = (
            "<div class='solved'>✓ Lab solved — the vulnerable flow was completed.</div>"
        )

    return f"""<!doctype html>
<html lang='en'>
<head>
  <meta charset='utf-8'>
  <title>{html.escape(title)}</title>
  <style>
    body {{
      margin: 0;
      background: #f2f5f7;
      color: #172b4d;
      font-family: Arial, sans-serif;
    }}
    header {{
      height: 88px;
      background: #fff;
      border-top: 4px solid #ff6633;
      border-bottom: 1px solid #ccd6dd;
    }}
    header div {{
      max-width: 1100px;
      margin: auto;
      padding: 25px 24px;
      font-size: 26px;
      font-weight: bold;
      color: #0d5278;
    }}
    main {{
      max-width: 1100px;
      margin: 36px auto;
      background: #fff;
      border: 1px solid #ccd6dd;
      padding: 34px;
    }}
    a {{ color: #006da8; }}
    label {{
      display: block;
      margin: 16px 0 6px;
      font-weight: bold;
    }}
    input {{
      padding: 12px;
      width: 360px;
      max-width: 100%;
      border: 1px solid #aebbc4;
    }}
    button {{
      margin-top: 20px;
      background: #ee3d32;
      color: #fff;
      border: 0;
      padding: 13px 22px;
      font-weight: bold;
      font-size: 16px;
      cursor: pointer;
    }}
    .notice, .error, .solved {{
      padding: 14px 18px;
      margin: 20px 0;
    }}
    .notice {{
      background: #edf8f1;
      border-left: 5px solid #2e8b57;
    }}
    .error {{
      background: #fff0ee;
      border-left: 5px solid #ee3d32;
    }}
    .solved {{
      background: #eef8f1;
      border: 1px solid #2e8b57;
      color: #176b3b;
      font-weight: bold;
    }}
    code, pre {{ font-family: Consolas, monospace; }}
    pre {{
      background: #f5f6f7;
      padding: 16px;
      overflow: auto;
    }}
  </style>
</head>
<body>
  <header><div>Web Security Academy Store</div></header>
  <main>{solved_banner}{body}</main>
  {script}
</body>
</html>"""


def json_response(data, status=200, headers=None):
    return web.Response(text=json.dumps(data), status=status, content_type="application/json", headers=headers or {})


def token(prefix):
    return prefix + "-" + secrets.token_hex(12)


def current_user(request):
    return USERS.get(SESSIONS.get(request.cookies.get("session", "")))


async def reset(request):
    SESSIONS.clear()
    PREAUTH.clear()
    FAILED.clear()
    STATE["solved"] = False
    return web.json_response({"reset": True, "mode": MODE})


async def status(request):
    return web.json_response({"mode": MODE, "solved": STATE["solved"], "active_sessions": len(SESSIONS)})


async def multiple_home(request):
    body = """<h1>Log in</h1><p>This login form sends JSON, like the original lab.</p>
<form id='login-form'><label>Username</label><input id='username' value='carlos'>
<label>Password</label><input id='password' type='password'><button>Log in</button></form>
<pre id='result'></pre><p><a href='/my-account'>My account</a></p>"""
    script = """<script>document.querySelector('#login-form').addEventListener('submit', async e => {e.preventDefault(); const r = await fetch('/login', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username:document.querySelector('#username').value, password:document.querySelector('#password').value})}); document.querySelector('#result').textContent = await r.text(); if(r.redirected) location=r.url;});</script>"""
    return web.Response(text=layout("Log in", body, script), content_type="text/html")


async def multiple_login(request):
    try:
        data = await request.json()
    except Exception:
        return json_response({"error": "JSON required"}, 400)
    username = str(data.get("username", ""))
    password = data.get("password")
    user = USERS.get(username)
    if not user:
        return json_response({"error": "Invalid username or password"}, 401)

    if isinstance(password, list):
        # VULNERABLE: one request containing an array is treated as one attempt.
        valid = any(str(candidate) == user["password"] for candidate in password)
        if valid:
            session = token("session")
            SESSIONS[session] = username
            response = web.HTTPFound("/my-account")
            response.set_cookie("session", session, httponly=True, samesite="Lax")
            return response
        return json_response({"error": "Invalid username or password"}, 401)

    now = time.time()
    attempts = [stamp for stamp in FAILED.get(username, []) if now - stamp < 10]
    if len(attempts) >= 5:
        FAILED[username] = attempts
        return json_response({"error": "Too many requests"}, 429)

    FAILED[username] = attempts + [now]
    if str(password) != user["password"]:
        return json_response({"error": "Invalid username or password"}, 401)

    session = token("session")
    SESSIONS[session] = username
    response = web.HTTPFound("/my-account")
    response.set_cookie("session", session, httponly=True, samesite="Lax")
    return response


async def twofa_login_page(request):
    body = """<h1>Log in</h1><form method='post' action='/login'>
<label>Username</label><input name='username' value='carlos'>
<label>Password</label><input name='password' type='password' value='montoya'>
<button>Log in</button></form>"""
    return web.Response(text=layout("Log in", body), content_type="text/html")


async def twofa_login(request):
    data = await request.post()
    if data.get("username") != "carlos" or data.get("password") != "montoya":
        body = "<div class='error'>Invalid username or password</div>"
        return web.Response(
            text=layout("Log in", body),
            status=401,
            content_type="text/html",
        )
    preauth = token("preauth")
    PREAUTH[preauth] = {"username": "carlos", "attempts": 0, "code": MFA_CODE}
    response = web.HTTPFound("/login2")
    response.set_cookie("preauth", preauth, httponly=True, samesite="Lax")
    return response


async def login2_page(request):
    state = PREAUTH.get(request.cookies.get("preauth", ""))
    if not state:
        return web.HTTPFound("/login")
    body = """<h1>Two-factor verification</h1><p>Enter the 4-digit security code.</p>
<form method='post' action='/login2'><label>MFA code</label><input name='mfa-code' maxlength='4' inputmode='numeric'><button>Verify</button></form>"""
    return web.Response(text=layout("Two-factor verification", body), content_type="text/html")


async def login2(request):
    preauth = request.cookies.get("preauth", "")
    state = PREAUTH.get(preauth)
    if not state:
        return web.HTTPFound("/login")
    data = await request.post()
    submitted_code = data.get("mfa-code", "")

    if submitted_code == state["code"]:
        session = token("session")
        SESSIONS[session] = "carlos"
        PREAUTH.pop(preauth, None)
        response = web.HTTPFound("/my-account")
        response.set_cookie("session", session, httponly=True, samesite="Lax")
        response.del_cookie("preauth")
        return response

    state["attempts"] += 1
    if state["attempts"] >= 2:
        PREAUTH.pop(preauth, None)
        response = web.HTTPFound("/login")
        response.del_cookie("preauth")
        return response
    return web.Response(text=layout("Two-factor verification", "<div class='error'>Incorrect security code</div>"), status=200, content_type="text/html")


async def account(request):
    user = current_user(request)
    if not user:
        return web.HTTPFound("/login")
    if user["username"] == "carlos":
        STATE["solved"] = True
    body = (
        f"<h1>My account</h1>"
        f"<div class='notice'>Logged in as {html.escape(user['username'])}</div>"
        f"<p>Email: {html.escape(user['email'])}</p>"
    )
    return web.Response(text=layout("My account", body), content_type="text/html")


async def dispatch(request):
    if request.path == "/reset":
        return await reset(request)
    if request.path == "/status":
        return await status(request)
    if MODE == "multiple-credentials":
        if request.path == "/":
            return await multiple_home(request)
        if request.path == "/login" and request.method == "POST":
            return await multiple_login(request)
        if request.path == "/my-account":
            return await account(request)
    if MODE == "two-fa":
        if request.path == "/login" and request.method == "GET":
            return await twofa_login_page(request)
        if request.path == "/login" and request.method == "POST":
            return await twofa_login(request)
        if request.path == "/login2" and request.method == "GET":
            return await login2_page(request)
        if request.path == "/login2" and request.method == "POST":
            return await login2(request)
        if request.path == "/my-account":
            return await account(request)
    return web.Response(text="Not found", status=404)


app = web.Application()
app.router.add_route("*", "/{tail:.*}", dispatch)

if __name__ == "__main__":
    print(f"[auth] mode={MODE} http://localhost:{PORT}")
    web.run_app(app, host="0.0.0.0", port=PORT)
