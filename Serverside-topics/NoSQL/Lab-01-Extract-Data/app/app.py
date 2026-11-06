"""Local MongoDB-style query simulator for two PortSwigger NoSQL labs.

Only the JavaScript predicates used by the exercises are modelled. No real
MongoDB service or general-purpose JavaScript evaluator is exposed.
"""

import html
import json
import os
import re
from aiohttp import web


MODE = os.getenv("LAB_MODE", "extraction")
SOLVED = False
USERS = {
    "wiener": {
        "_id": "u-1",
        "username": "wiener",
        "password": "peter",
        "email": "wiener@example.test",
        "passwordResetToken": "WienerReset123",
        "locked": False,
    },
    "administrator": {
        "_id": "u-2",
        "username": "administrator",
        "password": "security",
        "email": "admin@example.test",
        "passwordResetToken": "AdminReset123",
        "locked": False,
    },
    "carlos": {
        "_id": "u-3",
        "username": "carlos",
        "password": "unavailable",
        "email": "carlos@example.test",
        "passwordResetToken": "K7mQ2pR8tV4xN6bA",
        "locked": True,
    },
}

TITLE = {
    "extraction": "Exploiting NoSQL injection to extract data",
    "operator": "Exploiting NoSQL operator injection to extract unknown fields",
}


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


STYLE = """
body { margin:0; background:#f3f6fb; color:#172033;
       font:15px/1.6 'Segoe UI',Arial,sans-serif; }
header { background:#071b57; border-bottom:5px solid #ff6b35;
         color:white; padding:22px 7%; font-weight:800; letter-spacing:.08em; }
main { max-width:1100px; margin:auto; padding:34px 28px; }
h1 { font-size:clamp(28px,4vw,42px); line-height:1.15; }
.tag { background:#43b6f4; color:white; padding:3px 10px;
       border-radius:7px; font-size:12px; font-weight:800; }
.status { float:right; background:white; border:1px solid #d8e1ef;
          border-radius:999px; padding:8px 17px; font-weight:700; }
.done { background:#071b57; color:white; }
.grid { display:grid; grid-template-columns:1fr 1fr; gap:20px; }
.card { background:white; border:1px solid #dce4f0; border-radius:16px;
        padding:24px; box-shadow:0 10px 28px #10254a0f; }
label { display:block; font-weight:700; margin:12px 0 6px; }
input { width:100%; box-sizing:border-box; border:1px solid #c9d4e5;
        border-radius:9px; padding:11px; }
button,.button { display:inline-block; margin-top:15px; background:#071b57;
                 color:white; border:0; border-radius:9px; padding:11px 16px;
                 cursor:pointer; font-weight:700; text-decoration:none; }
pre { overflow:auto; background:#101827; color:#d7e7ff;
      border-radius:10px; padding:16px; font:13px Consolas,monospace; }
.notice { margin:16px 0; padding:13px 16px; border-left:4px solid #ff6b35;
          background:#fff4ed; }
.nav a { margin-right:20px; color:#135995; }
@media(max-width:780px) { .grid { grid-template-columns:1fr; }
                          .status { float:none; display:inline-block; } }
"""


def page(body: str, notice: str = "") -> web.Response:
    title = TITLE[MODE]
    status = "Solved" if SOLVED else "Not solved"
    banner = f'<div class="notice">{esc(notice)}</div>' if notice else ""
    markup = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title><style>{STYLE}</style></head>
<body><header>⌁ SECURE SHOP LABS</header><main>
<span class="tag">PRACTITIONER</span>
<span class="status {'done' if SOLVED else ''}">{status}</span>
<h1>{esc(title)}</h1>
<nav class="nav"><a href="/">Home</a><a href="/login">Log in</a>
<a href="/forgot-password">Forgot password</a>
<a href="/email-client">Email client</a></nav>
{banner}{body}</main></body></html>"""
    return web.Response(text=markup, content_type="text/html")


def home_body() -> str:
    return """<div class="grid"><section class="card">
<h2>Customer accounts</h2>
<p>Sign in with <code>wiener:peter</code>, then inspect the lookup request
in Burp Repeater.</p>
<a class="button" href="/user/lookup?user=wiener">Look up wiener</a>
</section><section class="card"><h2>Account recovery</h2>
<p>The password reset flow sends a token to the account's email address.
The Carlos mailbox is not available to you.</p>
<a class="button" href="/forgot-password">Forgot password</a>
</section></div>"""


def expression_matches(expression: str, user: dict) -> bool:
    """Evaluate the supported lab probes against one simulated document."""
    expression = expression.strip()
    if expression in {"1", "true", "'1'=='1'"}:
        return True
    if expression in {"0", "false", "'1'=='2'"}:
        return False

    length = re.fullmatch(
        r"this\.password\.length\s*<\s*(\d+)", expression
    )
    if length:
        return len(user["password"]) < int(length.group(1))

    character = re.fullmatch(
        r"this\.password\[(\d+)\]\s*==?=?\s*'([^']+)'",
        expression,
    )
    if character:
        index = int(character.group(1))
        password = user["password"]
        return index < len(password) and password[index] == character.group(2)

    field_exists = re.fullmatch(
        r"this\.([A-Za-z_][A-Za-z0-9_]*)\s*!=\s*''",
        expression,
    )
    if field_exists:
        value = user.get(field_exists.group(1))
        return value is not None and value != ""

    key_probe = re.fullmatch(
        r"Object\.keys\(this\)\[(\d+)\]\.match\('\^\.\{(\d+)\}"
        r"([A-Za-z0-9_])\.\*'\)",
        expression,
    )
    if key_probe:
        key_index, char_index = map(int, key_probe.group(1, 2))
        keys = list(user)
        if key_index >= len(keys):
            return False
        name = keys[key_index]
        return char_index < len(name) and name[char_index] == key_probe.group(3)

    value_probe = re.fullmatch(
        r"this\.([A-Za-z_][A-Za-z0-9_]*)\.match\('\^\.\{(\d+)\}"
        r"([A-Za-z0-9])\.\*'\)",
        expression,
    )
    if value_probe:
        field, char_index, candidate = value_probe.group(1, 2, 3)
        value = str(user.get(field, ""))
        index = int(char_index)
        return index < len(value) and value[index] == candidate

    return False


def lookup_match(raw: str, user: dict) -> bool:
    # Deliberately vulnerable shape: {"$where": "this.username == '" + raw + "'"}
    name = user["username"]
    if raw == name or raw == name + "'+'":
        return True
    prefix = name + "' && "
    if not raw.startswith(prefix):
        return False
    condition = raw[len(prefix):].split(" || 'a'=='b", 1)[0]
    return expression_matches(condition, user)


async def lookup(request: web.Request) -> web.Response:
    if MODE != "extraction":
        raise web.HTTPNotFound()
    raw = request.query.get("user", "")
    if raw.endswith("'") and raw.count("'") == 1:
        return page("<section class='card'>Query syntax error</section>")
    for user in USERS.values():
        if lookup_match(raw, user):
            return page(
                f"<section class='card'><h2>User: {esc(user['username'])}</h2>"
                "<p>Role: registered user</p></section>"
            )
    return page("<section class='card'>Could not find user</section>")


def field_matches(given: object, stored: str) -> bool:
    if isinstance(given, dict):
        if set(given) == {"$ne"}:
            return stored != given["$ne"]
        if set(given) == {"$regex"}:
            try:
                return re.search(str(given["$regex"]), stored) is not None
            except re.error:
                return False
        return False
    return given == stored


async def login(request: web.Request) -> web.Response:
    global SOLVED
    if request.method == "GET":
        return page("""<section class="card"><h2>Log in</h2>
<form method="post"><label>Username</label><input name="username">
<label>Password</label><input name="password" type="password">
<button>Log in</button></form></section>""")

    if request.content_type == "application/json":
        try:
            submitted = await request.json()
        except (ValueError, TypeError):
            return page("<section class='card'>Invalid JSON</section>")
    else:
        submitted = dict(await request.post())
    if not isinstance(submitted, dict):
        return page("<section class='card'>Invalid request</section>")

    name = submitted.get("username")
    user = USERS.get(name) if isinstance(name, str) else None
    if user is None or not field_matches(
        submitted.get("password"), user["password"]
    ):
        return page("<section class='card'>Invalid username or password</section>")

    if MODE == "operator" and "$where" in submitted:
        if not expression_matches(str(submitted["$where"]), user):
            return page("<section class='card'>Invalid username or password</section>")

    if user["locked"]:
        return page("<section class='card'>Account locked</section>")
    if MODE == "extraction" and name == "administrator":
        SOLVED = True
    if MODE == "operator" and name == "carlos":
        SOLVED = True
    response = page(
        f"<section class='card'><h2>My account: {esc(name)}</h2>"
        "<p>Successfully logged in.</p></section>"
    )
    response.set_cookie("session", f"session-{name}", httponly=True)
    return response


async def forgot_password(request: web.Request) -> web.Response:
    if MODE != "operator":
        raise web.HTTPNotFound()
    field = "passwordResetToken"
    supplied = request.query.get(field)
    if request.method == "GET":
        if supplied is None:
            return page("""<section class="card"><h2>Forgot password</h2>
<form method="post"><label>Username</label><input name="username">
<button>Send reset email</button></form></section>""")
        target = next(
            (user for user in USERS.values() if user[field] == supplied),
            None,
        )
        if target is None:
            return page("<section class='card'>Invalid token</section>")
        return page(
            f"<section class='card'><h2>Reset password for "
            f"{esc(target['username'])}</h2><form method='post'>"
            f"<input type='hidden' name='{field}' value='{esc(supplied)}'>"
            "<label>New password</label><input name='new-password' "
            "type='password'><button>Reset password</button></form></section>"
        )

    form = await request.post()
    supplied = form.get(field)
    if supplied is None:
        return page(
            "<section class='card'>If the account exists, a reset email "
            "has been sent.</section>"
        )
    target = next(
        (user for user in USERS.values() if user[field] == supplied),
        None,
    )
    if target is None:
        return page("<section class='card'>Invalid token</section>")
    target["password"] = str(form.get("new-password", ""))
    target["locked"] = False
    target[field] = ""
    return page("<section class='card'>Password updated. Log in now.</section>")


async def email_client(request: web.Request) -> web.Response:
    return page(
        "<section class='card'><h2>Email client</h2>"
        "<p>Your test mailbox is available. Carlos's reset email is "
        "delivered to his own mailbox and is not visible here.</p></section>"
    )


app = web.Application()
app.add_routes([
    web.get("/", lambda request: page(home_body())),
    web.get("/user/lookup", lookup),
    web.get("/login", login),
    web.post("/login", login),
    web.get("/forgot-password", forgot_password),
    web.post("/forgot-password", forgot_password),
    web.get("/email-client", email_client),
])
web.run_app(app, host="0.0.0.0", port=80)
