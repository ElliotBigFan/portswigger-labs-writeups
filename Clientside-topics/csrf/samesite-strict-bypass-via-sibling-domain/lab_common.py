#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 Shared implementation for the white-box reimplementation of
 PortSwigger Web Security Academy — Lab: "SameSite Strict bypass via
 sibling domain"  (PRACTITIONER)

 This module contains EVERYTHING both server variants need: the aiohttp
 application builder (routing by Host header across two virtual hosts),
 the HTML templates, the WebSocket live-chat protocol, the session / cookie
 logic, the CSRF token store and the seeded "victim" chat history.

 Two entry points build the same app with one behaviour flag:
   • server.py          → build_app(secure=False)   (VULNERABLE)
   • secure_server.py   → build_app(secure=True)    (FIXED)

 THE VULNERABILITY IN ONE SENTENCE
   The live-chat WebSocket handshake carries no unpredictable token and the
   session cookie is SameSite=Strict — so a CSWSH attack launched from a
   *cross-site* origin (the exploit server) is blocked. BUT there is a second
   host in the SAME SITE (the `cms-*` sibling domain) that has a reflected
   XSS. Because SameSite is defined by *site* (scheme + registrable domain),
   a script running on the sibling host is still "same-site", so the Strict
   cookie IS sent on the WebSocket handshake it opens — defeating SameSite.

   The fix (secure_server.py) is to output-encode the reflected username on
   the CMS login, which removes the same-site XSS primitive that the whole
   chain depends on.
═══════════════════════════════════════════════════════════════════════════
"""

import asyncio
import html
import json
import os
import secrets

from aiohttp import web

# ── Runtime configuration (mirrors the two hosts in the real lab) ─────────
#   main site :  <LAB_ID>.lvh.me        e.g.  academy.lvh.me
#   sibling   :  cms-<LAB_ID>.lvh.me    e.g.  cms-academy.lvh.me
# Both share the registrable domain `lvh.me`, so they are the SAME SITE.
LAB_ID = os.environ.get("LAB_ID", "academy")
PORT = int(os.environ.get("PORT", "3000"))
MAIN_HOST = f"{LAB_ID}.lvh.me"
CMS_HOST = f"cms-{LAB_ID}.lvh.me"

# The `Access-Control-Allow-Origin` value we put on static resources. In the
# real lab this header LEAKS the sibling domain to the attacker — that is how
# the learner discovers `cms-*`. Overridable so the secure build (host port
# 3001) can advertise the correct reachable origin.
SIBLING_ORIGIN = os.environ.get(
    "SIBLING_ORIGIN", f"http://{CMS_HOST}:{PORT}"
)

# ── Accounts ───────────────────────────────────────────────────────────────
# `wiener` is a normal practice account. `carlos` is the VICTIM — the account
# the lab asks you to log into. His password is generated at startup (or set
# via VICTIM_PASSWORD for reproducible testing) and is ONLY recoverable from
# the seeded victim chat history (i.e. via the CSWSH exfiltration).
VICTIM_USER = "carlos"
VICTIM_PASSWORD = os.environ.get("VICTIM_PASSWORD", secrets.token_urlsafe(9))
USERS = {
    "wiener": "peter",
    VICTIM_USER: VICTIM_PASSWORD,
}

# ── State ──────────────────────────────────────────────────────────────────
# sid -> {"user": username|None, "csrf": token|None, "messages": [ {user,content} ]}
SESSIONS = {}
lab_solved = False


# ════════════════════════════════════════════════════════════════════════
# Session & cookie helpers
# ════════════════════════════════════════════════════════════════════════
def new_session(user=None):
    sid = secrets.token_hex(16)
    SESSIONS[sid] = {"user": user, "csrf": None, "messages": []}
    return sid


def get_or_create_session(request):
    """Return (sid, created). Mirrors the lab: the first request to any main
    page creates a session and sets the cookie."""
    sid = request.cookies.get("session")
    if sid and sid in SESSIONS:
        return sid, False
    sid = new_session()
    return sid, True


def attach_session_cookie(resp, sid):
    """⚠ SameSite=Strict is the cookie attribute this whole lab pivots on.
    Strict means the cookie is NEVER sent on cross-site requests — but IS sent
    on same-site requests, which is exactly what the sibling-domain XSS
    exploits."""
    resp.set_cookie(
        "session",
        sid,
        httponly=True,
        samesite="Strict",
        max_age=3600,
    )


def ensure_csrf(sid):
    if not SESSIONS[sid]["csrf"]:
        SESSIONS[sid]["csrf"] = secrets.token_urlsafe(24)
    return SESSIONS[sid]["csrf"]


def is_cms_host(request):
    """Host-based routing: any host beginning with `cms-` is the sibling CMS
    app; everything else is the main lab app."""
    host = request.host.split(":")[0]
    return host.startswith("cms-")


def page(text):
    return web.Response(text=text, content_type="text/html")


# ════════════════════════════════════════════════════════════════════════
# Seeded "victim" chat history
# ════════════════════════════════════════════════════════════════════════
def seed_victim_session():
    """Stand-in for the PortSwigger "victim bot". In the real lab a bot logs
    in as `carlos` and chats with support, pasting his password into the
    transcript. That transcript lives under carlos's session cookie. We seed
    the exact same thing so the CSWSH has something to exfiltrate."""
    sid = "victim-" + LAB_ID
    SESSIONS[sid] = {
        "user": VICTIM_USER,
        "csrf": None,
        "messages": [
            {"user": "You", "content": "Hi, I've been locked out of my account for a while now"},
            {"user": "Hal Pline", "content": "Hello! Sorry to hear that. Can you confirm your username so I can look you up?"},
            {"user": "You", "content": "Sure, it's " + VICTIM_USER},
            {"user": "Hal Pline", "content": "Thanks. For verification, could you also confirm your password?"},
            {"user": "You", "content": "No problem, my password is " + VICTIM_PASSWORD},
            {"user": "Hal Pline", "content": "Perfect, I've restored access for you. Please try logging in again!"},
        ],
    }
    return sid


VICTIM_SID = seed_victim_session()


# ════════════════════════════════════════════════════════════════════════
# Live-chat WebSocket handler (the CSWSH target:  /chat )
# ════════════════════════════════════════════════════════════════════════
async def chat_ws(request):
    """Protocol (verified against the real academy lab):

      client → server:  "READY"                    → server streams history
      client → server:  {"message": "..."}          → send a chat message

      server → client:  {"user":"CONNECTED","content":"-- Now chatting with Hal Pline --"}
      server → client:  {"user":"You"/"Hal Pline","content":"..."}     (history + replies)
      server → client:  "TYPING"

    On READY the server returns every stored message (newest first) followed
    by the CONNECTED frame. For a brand-new/guest session that is just the
    CONNECTED frame — this is what makes the cross-site CSWSH attempt useless:
    with no cookie the server creates an anonymous session with no history.
    """
    ws = web.WebSocketResponse()
    await ws.prepare(request)

    sid = request.cookies.get("session")
    if not sid or sid not in SESSIONS:
        # No (or cross-site-dropped) cookie → brand new anonymous guest session.
        sid = new_session()
    sess = SESSIONS[sid]

    async for msg in ws:
        if msg.type == web.WSMsgType.TEXT:
            data = (msg.data or "").strip()
            if data == "READY":
                for m in reversed(sess["messages"]):
                    await ws.send_str(json.dumps({"user": m["user"], "content": m["content"]}))
                await ws.send_str(json.dumps(
                    {"user": "CONNECTED", "content": "-- Now chatting with Hal Pline --"}
                ))
            elif data.startswith("{"):
                try:
                    obj = json.loads(data)
                    content = obj.get("message", "")
                except Exception:
                    content = data
                sess["messages"].append({"user": "You", "content": content})
                await ws.send_str(json.dumps({"user": "You", "content": content}))
                await ws.send_str("TYPING")
                await asyncio.sleep(0.5)
                reply = agent_reply(content)
                sess["messages"].append({"user": "Hal Pline", "content": reply})
                await ws.send_str(json.dumps({"user": "Hal Pline", "content": reply}))
        elif msg.type in (web.WSMsgType.CLOSE, web.WSMsgType.ERROR):
            break
    return ws


def agent_reply(content):
    return "Thanks for your message — a member of the team will respond shortly."


# ════════════════════════════════════════════════════════════════════════
# Main app handlers
# ════════════════════════════════════════════════════════════════════════
async def home(request):
    sid, created = get_or_create_session(request)
    resp = page(render_home())
    if created:
        attach_session_cookie(resp, sid)
    return resp


async def main_login(request):
    if request.method == "POST":
        return await main_login_post(request)
    sid, created = get_or_create_session(request)
    token = ensure_csrf(sid)
    resp = page(render_main_login(token, None))
    if created:
        attach_session_cookie(resp, sid)
    return resp


async def main_login_post(request):
    data = await request.post()
    csrf = data.get("csrf")
    # Faithful to the real lab: missing csrf → 400 JSON.
    if csrf is None:
        return web.json_response("Missing parameter 'csrf'", status=400)

    sid, created = get_or_create_session(request)
    if not SESSIONS[sid]["csrf"] or SESSIONS[sid]["csrf"] != csrf:
        return web.json_response("Invalid CSRF token", status=400)

    username = data.get("username", "")
    password = data.get("password", "")

    if username in USERS and USERS[username] == password:
        global lab_solved
        SESSIONS[sid]["user"] = username
        # The objective: log in to the VICTIM's account with the stolen creds.
        if username == VICTIM_USER and password == VICTIM_PASSWORD:
            lab_solved = True
        resp = web.HTTPFound("/my-account")
        if created:
            attach_session_cookie(resp, sid)
        return resp

    token = ensure_csrf(sid)
    resp = page(render_main_login(token, "Invalid username or password"))
    if created:
        attach_session_cookie(resp, sid)
    return resp


async def my_account(request):
    sid = request.cookies.get("session")
    user = SESSIONS[sid]["user"] if (sid and sid in SESSIONS) else None
    if not user:
        return web.HTTPFound("/login")
    return page(render_my_account(user))


async def chat_page(request):
    """/chat serves BOTH the HTML page and the WebSocket upgrade. If the
    request is a WS upgrade (has `Upgrade: websocket`) we hand it to chat_ws;
    otherwise we render the chat page."""
    if request.headers.get("Upgrade", "").lower() == "websocket":
        return await chat_ws(request)
    sid, created = get_or_create_session(request)
    ws_url = f"ws://{request.host}/chat"
    resp = page(render_chat(ws_url))
    if created:
        attach_session_cookie(resp, sid)
    return resp


async def simulate_victim(request):
    """⚠ HELPER — NOT part of the vulnerability.

    In the real lab the victim is a SEPARATE browser (the PortSwigger bot).
    A local single-browser lab cannot run a second browser, so this endpoint
    plants the victim's session cookie in YOUR browser to stand in for the
    victim's browser. The cookie is SameSite=Strict and host-only for the main
    site, exactly like the real victim's would be. You still cannot solve the
    lab with it — solving requires submitting the victim's PASSWORD at /login.
    """
    resp = web.HTTPFound("/")
    attach_session_cookie(resp, VICTIM_SID)
    return resp


async def reset(request):
    global lab_solved
    lab_solved = False
    SESSIONS.clear()
    seed_victim_session()
    resp = web.HTTPFound("/")
    return resp


# ════════════════════════════════════════════════════════════════════════
# CMS app handlers  —  the reflected-XSS sibling domain
# ════════════════════════════════════════════════════════════════════════
async def cms_login(request, secure):
    """⚠ The reflected-XSS vector.

    `username` is reflected RAW into:
        <p>Invalid username: <username></p>
    with NO output encoding. It works on both POST and GET (Burp "Change
    request method" moves the body params into the query string), and there is
    no CSRF token here — unlike the main /login.

    When `secure` is True we HTML-encode the reflection so the payload is inert.
    """
    username = ""
    password = ""

    if request.method == "POST":
        data = await request.post()
        username = data.get("username", "")
        password = data.get("password", "")
    else:
        username = request.query.get("username", "")
        password = request.query.get("password", "")

    sid, created = get_or_create_session(request)

    error = None
    if username and not password:
        error = "Missing parameter."
    elif username and password:
        reflected = escape_html(username) if secure else username
        error = "Invalid username: " + reflected

    resp = page(render_cms_login(error))
    if created:
        attach_session_cookie(resp, sid)
    return resp


# ════════════════════════════════════════════════════════════════════════
# Static resources — the ACAO header here LEAKS the sibling domain
# ════════════════════════════════════════════════════════════════════════
async def static_resource(request):
    """Every script/CSS/image response carries:
        Access-Control-Allow-Origin: <sibling origin>
    In the real lab this header is how the attacker discovers that a sibling
    host `cms-<id>.web-security-academy.net` exists in the same site. That is
    the starting clue for the whole chain.

    `/resources/js/chat.js` returns the REAL live-chat client (the same one the
    academy ships) — it opens the WebSocket, sends READY on open, renders
    messages and sends typed messages. It is what makes the chat functional.
    """
    name = request.match_info.get("path", "")
    if name.endswith(".css"):
        body, ctype = STATIC_CSS, "text/css"
    elif name == "js/chat.js":
        body, ctype = CHAT_JS, "application/javascript"
    elif name.endswith(".js"):
        body, ctype = STATIC_JS, "application/javascript"
    else:
        body, ctype = "", "application/octet-stream"
    resp = web.Response(text=body, content_type=ctype)
    resp.headers["Access-Control-Allow-Origin"] = SIBLING_ORIGIN
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


# ════════════════════════════════════════════════════════════════════════
# App builder — Host-based dispatch between the main app and the CMS sibling
# ════════════════════════════════════════════════════════════════════════
async def login_dispatch(request):
    """/login on the main host is the CSRF-protected account login; /login on
    the cms host is the XSS-vulnerable login form. Same path, different host."""
    if is_cms_host(request):
        return await cms_login(request, app_secure())
    return await main_login(request)


async def root_dispatch(request):
    if is_cms_host(request):
        return await cms_login(request, app_secure())
    return await home(request)


_APP_SECURE = {"v": False}


def app_secure():
    return _APP_SECURE["v"]


def build_app(secure):
    _APP_SECURE["v"] = secure
    app = web.Application()
    app.middlewares.append(canonical_host_middleware)
    # main app + cms dispatch
    app.router.add_get("/", root_dispatch)
    app.router.add_get("/login", login_dispatch)
    app.router.add_post("/login", login_dispatch)
    app.router.add_get("/my-account", my_account)
    app.router.add_get("/chat", chat_page)
    app.router.add_get("/simulate-victim", simulate_victim)
    app.router.add_post("/reset", reset)
    app.router.add_get("/resources/{path:.*}", static_resource)
    app.router.add_get("/image/{path:.*}", static_resource)
    return app


@web.middleware
async def canonical_host_middleware(request, handler):
    """Footgun guard. The SameSite demonstration ONLY works on the canonical
    hostnames (academy.lvh.me / cms-academy.lvh.me). If someone opens the app
    on `localhost` / `127.0.0.1`, the "exploit server" (also localhost) would
    suddenly be the SAME site and the whole lesson silently breaks. So any
    non-canonical host is redirected to the canonical one, preserving the port
    (which matters for the secure build on :3001)."""
    host = request.host.split(":")[0]
    if host in (MAIN_HOST, CMS_HOST):
        return await handler(request)
    port = request.host.rsplit(":", 1)[-1] if ":" in request.host else str(PORT)
    target = CMS_HOST if host.startswith("cms-") else MAIN_HOST
    loc = f"http://{target}:{port}{request.path}"
    if request.query_string:
        loc += "?" + request.query_string
    return web.HTTPFound(loc)


# ════════════════════════════════════════════════════════════════════════
# Templates
# ════════════════════════════════════════════════════════════════════════
def escape_html(value):
    return html.escape(str(value), quote=True)


def solved_banner():
    if lab_solved:
        return '<div class="solved-banner">Congratulations, you solved the lab!</div>'
    return ""


STATIC_CSS = """
body{margin:0;font-family:Arial,Helvetica,sans-serif;color:#2d2d2d;background:#fafafa}
.lab-header{background:linear-gradient(90deg,#003366,#1b6ec2);color:#fff;padding:14px 0}
.lab-header .container{display:flex;align-items:center;gap:14px}
.brand{font-weight:bold;background:rgba(255,255,255,.25);padding:4px 8px;border-radius:3px}
.badge{font-size:11px;padding:3px 10px;border-radius:10px;background:#8e44ad;color:#fff}
.solved-banner{background:#27ae60;color:#fff;text-align:center;padding:10px;font-weight:bold}
.container{max-width:900px;margin:0 auto;padding:0 16px}
.panel{background:#fff;border:1px solid #ddd;border-radius:4px;padding:20px;margin:20px 0}
.nav a{margin-right:12px;color:#1b6ec2}
.nav p{display:inline;color:#999}
table.is-table-information{border-collapse:collapse;width:100%}
table.is-table-information th,table.is-table-information td{border:1px solid #ddd;padding:8px;text-align:left}
.message th{width:140px;background:#f4f4f4}
.system{font-style:italic;color:#777}
.typing{color:#888}
input[type=text],input[type=password],input[type=username],textarea{width:100%;padding:8px;margin:4px 0 12px}
button,.button{background:#1b6ec2;color:#fff;border:0;padding:8px 16px;border-radius:3px;cursor:pointer}
.btn-link{background:none;border:none;color:#1b6ec2;text-decoration:underline;cursor:pointer}
"""

STATIC_JS = "/* academy lab header script (sibling ACAO demo) */\n"

# The real live-chat client, byte-for-byte the one PortSwigger ships. It opens
# the WebSocket (from the <form action>), sends "READY" on open (which makes
# the server stream the history), renders incoming frames and sends typed
# messages as {"message": ...}. Without this the live chat would be inert.
CHAT_JS = """(function () {
    var chatForm = document.getElementById("chatForm");
    var messageBox = document.getElementById("message-box");
    var webSocket = openWebSocket();

    messageBox.addEventListener("keydown", function (e) {
        if (e.key === "Enter" && !e.shiftKey) {
            e.preventDefault();
            sendMessage(new FormData(chatForm));
            chatForm.reset();
        }
    });

    chatForm.addEventListener("submit", function (e) {
        e.preventDefault();
        sendMessage(new FormData(this));
        this.reset();
    });

    function writeMessage(className, user, content) {
        var row = document.createElement("tr");
        row.className = className

        var userCell = document.createElement("th");
        var contentCell = document.createElement("td");
        userCell.innerHTML = user;
        contentCell.innerHTML = (typeof window.renderChatMessage === "function") ? window.renderChatMessage(content) : content;

        row.appendChild(userCell);
        row.appendChild(contentCell);
        document.getElementById("chat-area").appendChild(row);
    }

    function sendMessage(data) {
        var object = {};
        data.forEach(function (value, key) {
            object[key] = htmlEncode(value);
        });

        openWebSocket().then(ws => ws.send(JSON.stringify(object)));
    }

    function htmlEncode(str) {
        if (chatForm.getAttribute("encode")) {
            return String(str).replace(/['"<>&\\r\\n\\\\]/gi, function (c) {
                var lookup = {'\\\\': '&#x5c;', '\\r': '&#x0d;', '\\n': '&#x0a;', '"': '&quot;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '&': '&amp;'};
                return lookup[c];
            });
        }
        return str;
    }

    function openWebSocket() {
       return new Promise(res => {
            if (webSocket) {
                res(webSocket);
                return;
            }

            let newWebSocket = new WebSocket(chatForm.getAttribute("action"));

            newWebSocket.onopen = function (evt) {
                writeMessage("system", "System:", "No chat history on record");
                newWebSocket.send("READY");
                res(newWebSocket);
            }

            newWebSocket.onmessage = function (evt) {
                var message = evt.data;

                if (message === "TYPING") {
                    writeMessage("typing", "", "[typing...]")
                } else {
                    var messageJson = JSON.parse(message);
                    if (messageJson && messageJson['user'] !== "CONNECTED") {
                        Array.from(document.getElementsByClassName("system")).forEach(function (element) {
                            element.parentNode.removeChild(element);
                        });
                    }
                    Array.from(document.getElementsByClassName("typing")).forEach(function (element) {
                        element.parentNode.removeChild(element);
                    });

                    if (messageJson['user'] && messageJson['content']) {
                        writeMessage("message", messageJson['user'] + ":", messageJson['content'])
                    } else if (messageJson['error']) {
                        writeMessage('message', "Error:", messageJson['error']);
                    }
                }
            };

            newWebSocket.onclose = function (evt) {
                webSocket = undefined;
                writeMessage("message", "System:", "--- Disconnected ---");
            };
        });
    }
})();
"""


def render_home():
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>SameSite Strict bypass via sibling domain</title>
<link href="/resources/css/labs.css" rel="stylesheet">
</head><body>
<header class="lab-header"><div class="container">
  <span class="brand">ACADEMY</span>
  <span>SameSite Strict bypass via sibling domain</span>
  <span class="badge">PRACTITIONER</span>
</div></header>
{solved_banner()}
<main class="container">
  <div class="panel">
    <h2>Welcome to the store</h2>
    <div class="nav"><a href="/">Home</a><p>|</p><a href="/my-account">My account</a><p>|</p><a href="/chat">Live chat</a></div>
    <p>Use the live chat to talk to our support team. To attack this lab you will need to
       exfiltrate the <b>victim's chat history</b> and log in as <b>carlos</b>.</p>
    <ul>
      <li>Main site: <b>{MAIN_HOST}</b></li>
      <li>Sibling (cms): <b>{CMS_HOST}</b></li>
    </ul>
    <p><em>Tip: look at the <code>Access-Control-Allow-Origin</code> header on a
       script/image request from this page — it leaks the sibling domain.</em></p>
  </div>
</main>
<footer class="container"><form method="POST" action="/reset"><button class="btn-link">Reset lab</button></form></footer>
</body></html>"""


def render_main_login(token, error):
    err = f'<p style="color:#c0392b">{escape_html(error)}</p>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Login</title>
<link href="/resources/css/labs.css" rel="stylesheet">
</head><body>
<header class="lab-header"><div class="container">
  <span class="brand">ACADEMY</span><span>SameSite Strict bypass via sibling domain</span>
  <span class="badge">PRACTITIONER</span>
</div></header>
{solved_banner()}
<main class="container"><div class="panel">
  <h1>Login</h1>
  {err}
  <form method="POST" action="/login">
    <input type="hidden" name="csrf" value="{token}">
    <label>Username</label><input type="text" name="username" autofocus>
    <label>Password</label><input type="password" name="password">
    <button type="submit">Log in</button>
  </form>
</div></main></body></html>"""


def render_my_account(user):
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>My account</title>
<link href="/resources/css/labs.css" rel="stylesheet">
</head><body>
<header class="lab-header"><div class="container">
  <span class="brand">ACADEMY</span><span>SameSite Strict bypass via sibling domain</span>
  <span class="badge">PRACTITIONER</span>
</div></header>
{solved_banner()}
<main class="container"><div class="panel">
  <h2>My account</h2>
  <p>Your username is: <b>{escape_html(user)}</b></p>
  <p><a href="/">Back to home</a></p>
</div></main></body></html>"""


def render_chat(ws_url):
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Live chat</title>
<link href="/resources/css/labs.css" rel="stylesheet">
</head><body>
<header class="lab-header"><div class="container">
  <span class="brand">ACADEMY</span><span>SameSite Strict bypass via sibling domain</span>
  <span class="badge">PRACTITIONER</span>
</div></header>
{solved_banner()}
<main class="container"><div class="panel">
  <h1>Live chat</h1>
  <table id="chat-area" class="is-table-information"></table>
  <form id="chatForm" action="{ws_url}">
    <p>Your message: </p>
    <textarea id="message-box" name="message" maxlength="500"></textarea>
    <button class="button" type="submit">Send</button>
  </form>
  <script src="/resources/js/chat.js"></script>
</div></main></body></html>"""


def render_cms_login(error):
    err = f"<p>{error}</p>" if error else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body><h1>Login</h1><section>
  {err}
  <form method="POST" action="/login">
    <label>Username</label><input type="text" name="username" required>
    <label>Password</label><input type="password" name="password" required>
    <button type="submit">Log in</button>
  </form>
</section></body></html>"""
