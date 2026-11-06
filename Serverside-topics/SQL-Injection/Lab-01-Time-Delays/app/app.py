import asyncio
import html
import os
import re
import sqlite3
from urllib.parse import unquote_plus
import xml.etree.ElementTree as ET
from aiohttp import web


MODE = os.getenv("LAB_MODE", "time")
ADMIN_PASSWORD = "c0ffee1234567890abcd"
INTERACTIONS: list[dict[str, str]] = []
SOLVED = False

LABS = {
    "time": {
        "title": "Blind SQL injection with time delays and information retrieval",
        "port": "8501",
        "description": (
            "Use a synchronous TrackingId query to infer the administrator "
            "password one condition at a time."
        ),
    },
    "oob": {
        "title": "Blind SQL injection with out-of-band interaction",
        "port": "8502",
        "description": (
            "Trigger an out-of-band DNS-style interaction from an "
            "asynchronous SQL query."
        ),
    },
    "oob-exfil": {
        "title": "Blind SQL injection with out-of-band data exfiltration",
        "port": "8503",
        "description": (
            "Use an out-of-band callback to move the administrator password "
            "into a controlled hostname."
        ),
    },
    "xml": {
        "title": "SQL injection with filter bypass via XML encoding",
        "port": "8504",
        "description": (
            "Bypass a raw-input filter because the XML parser decodes "
            "character references later."
        ),
    },
}


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def layout(body: str, notice: str = "") -> str:
    lab = LABS[MODE]
    status = "Solved" if SOLVED else "Not solved"
    banner = f'<div class="notice ok">{esc(notice)}</div>' if notice else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(lab['title'])}</title>
<style>
:root {{ --navy:#071b57; --blue:#1b7bd7; --orange:#ff6b35; --ink:#172033; --muted:#68738a; --panel:#fff; --bg:#f3f6fb; }}
* {{ box-sizing:border-box }} body {{ margin:0; background:var(--bg); color:var(--ink); font:15px/1.6 Inter,Segoe UI,Arial,sans-serif }}
.top {{ background:var(--navy); color:#fff; border-bottom:5px solid var(--orange) }} .top-inner {{ max-width:1120px; margin:auto; padding:24px 28px }}
.brand {{ display:flex; align-items:center; gap:12px; font-weight:800; letter-spacing:.08em; text-transform:uppercase }}
.brand-mark {{ width:38px; height:38px; border:2px solid #fff; border-radius:12px; display:grid; place-items:center; font-size:20px }}
.hero {{ max-width:1120px; margin:auto; padding:34px 28px 18px }} .tag {{ display:inline-block; background:#43b6f4; color:#fff; border-radius:7px; padding:2px 10px; font-size:12px; font-weight:800; text-transform:uppercase; letter-spacing:.06em }}
h1 {{ font-size:clamp(26px,4vw,43px); line-height:1.12; margin:12px 0 10px }} h2 {{ margin-top:0 }} p {{ color:var(--muted) }}
.status {{ float:right; background:#fff; border:1px solid #d9e1ef; border-radius:999px; padding:9px 18px; color:#41516b; font-weight:700 }} .status.done {{ background:var(--navy); color:#fff }}
.wrap {{ max-width:1120px; margin:auto; padding:0 28px 48px }} .grid {{ display:grid; grid-template-columns:1.1fr .9fr; gap:20px }}
.card {{ background:var(--panel); border:1px solid #dce4f0; border-radius:16px; padding:24px; box-shadow:0 10px 28px rgba(16,37,74,.06) }}
.card + .card {{ margin-top:20px }} label {{ display:block; font-weight:700; margin:12px 0 6px }} input,textarea {{ width:100%; border:1px solid #c9d4e5; border-radius:9px; padding:11px 12px; font:inherit }} button,.button {{ display:inline-block; margin-top:16px; background:var(--navy); color:#fff; border:0; border-radius:9px; padding:11px 16px; cursor:pointer; text-decoration:none; font-weight:700 }} button:hover,.button:hover {{ background:var(--blue) }}
code,pre {{ font-family:Consolas,monospace }} pre {{ overflow:auto; background:#101827; color:#d7e7ff; border-radius:10px; padding:16px; font-size:13px }} .notice {{ margin:16px 0; padding:13px 16px; border-left:4px solid var(--orange); background:#fff4ed }} .notice.ok {{ border-color:#2a9d68; background:#edf9f2; color:#17613d }}
.pill {{ display:inline-block; margin:4px 4px 0 0; padding:4px 9px; border-radius:999px; background:#e8f2ff; color:#1b5e9c; font-size:12px }} .small {{ font-size:13px }}
@media(max-width:780px) {{ .grid {{ grid-template-columns:1fr }} .status {{ float:none; display:inline-block; margin-top:10px }} .hero,.wrap,.top-inner {{ padding-left:18px; padding-right:18px }} }}
</style></head><body><header class="top"><div class="top-inner"><div class="brand"><span class="brand-mark">⌁</span> Secure Shop Labs</div></div></header>
<section class="hero"><span class="tag">Practitioner</span><span class="status {'done' if SOLVED else ''}">{'✓ ' if SOLVED else ''}{status}</span>
<h1>{esc(lab['title'])}</h1><p>{esc(lab['description'])}</p></section><main class="wrap">{banner}{body}</main></body></html>"""


def home_body() -> str:
    if MODE == "time":
        details = """<h2>Tracking analytics</h2><p>Every visit sends a <code>TrackingId</code> cookie to a synchronous database lookup.</p>
<form method="post" action="/visit"><button>Send analytics request</button></form>
<p class="small">Use Burp Repeater and edit the cookie. A true condition adds a two-second delay.</p>"""
    elif MODE == "oob":
        details = """<h2>Tracking analytics</h2><p>The lookup runs asynchronously. A normal response is returned even if the SQL expression causes an external interaction.</p>
<form method="post" action="/visit"><button>Send analytics request</button></form>
<a class="button" href="/interactions.php">Open interaction log</a>"""
    elif MODE == "oob-exfil":
        details = """<h2>Tracking analytics</h2><p>Use a controlled callback hostname to observe data returned by the database.</p>
<form method="post" action="/visit"><button>Send analytics request</button></form>
<a class="button" href="/interactions.php">Open interaction log</a>"""
    else:
        details = """<h2>Stock checker</h2><p>The backend accepts XML and applies a filter before parsing it.</p>
<form id="stock-form"><label>XML request</label><textarea id="stock-xml" rows="10">&lt;stockCheck&gt;&lt;productId&gt;1&lt;/productId&gt;&lt;storeId&gt;1&lt;/storeId&gt;&lt;/stockCheck&gt;</textarea><button>Check stock</button></form>
<script>document.querySelector('#stock-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const response = await fetch('/product/stock', {
    method: 'POST',
    headers: {'Content-Type': 'application/xml'},
    body: document.querySelector('#stock-xml').value
  });
  document.open(); document.write(await response.text()); document.close();
});</script>"""
    return f"""<div class="grid"><section class="card">{details}</section><section class="card"><h2>Account</h2><p>When you recover the administrator password, sign in here.</p>
<form method="post" action="/login"><label>Username</label><input name="username" value="administrator"><label>Password</label><input name="password" type="password"><button>Log in</button></form>
<p class="small"><span class="pill">Burp Repeater</span><span class="pill">Burp Intruder</span><span class="pill">OAST</span></p></section></div>"""


def truth_from_condition(value: str) -> bool:
    if re.search(r"1\s*=\s*2", value):
        return False
    if re.search(r"1\s*=\s*1", value):
        return True
    if re.search(r"username\s*=\s*'administrator'", value, re.I):
        length = re.search(r"LENGTH\s*\(password\)\s*>\s*(\d+)", value, re.I)
        if length:
            return len(ADMIN_PASSWORD) > int(length.group(1))
        char = re.search(r"SUBSTRING\s*\(password\s*,\s*(\d+)\s*,\s*1\)\s*=\s*'([^']+)'", value, re.I)
        if char:
            pos = int(char.group(1)) - 1
            return 0 <= pos < len(ADMIN_PASSWORD) and ADMIN_PASSWORD[pos] == char.group(2)
        return True
    return False


async def visit(request: web.Request) -> web.Response:
    global SOLVED
    tracking = unquote_plus(request.cookies.get("TrackingId", "demo"))
    query = f"SELECT tracking_id FROM analytics WHERE tracking_id = '{tracking}'"
    if MODE == "time" and "pg_sleep" in tracking:
        if truth_from_condition(query):
            await asyncio.sleep(2)
    if MODE in {"oob", "oob-exfil"}:
        domains = re.findall(
            r"(?:[A-Za-z0-9-]+\.)+(?:local|net|test|com)",
            tracking,
            re.I,
        )
        if domains and "EXTRACTVALUE" in query.upper() and "XMLTYPE" in query.upper():
            hostname = domains[-1]
            if MODE == "oob-exfil" and re.search(
                r"SELECT\s+password\s+FROM\s+users\s+WHERE\s+username",
                query,
                re.I,
            ):
                hostname = f"{ADMIN_PASSWORD}.{hostname}"

            async def record_interaction() -> None:
                global SOLVED
                await asyncio.sleep(0.15)
                INTERACTIONS.append({"type": "DNS lookup", "host": hostname})
                if MODE == "oob":
                    SOLVED = True

            asyncio.create_task(record_interaction())
    response = web.Response(text=layout(home_body()), content_type="text/html")
    if "TrackingId" not in request.cookies:
        response.set_cookie("TrackingId", "demo")
    return response


async def check_stock(request: web.Request) -> web.Response:
    raw = await request.text()
    if any(token in raw.upper() for token in ("UNION", "SELECT", "--", "'")):
        return web.Response(
            text=layout(home_body(), "Request blocked: potential attack detected."),
            status=403,
            content_type="text/html",
        )
    try:
        root = ET.fromstring(raw)
        product = root.findtext("productId", "")
        store = root.findtext("storeId", "")
        sql = (
            "SELECT stock FROM stock WHERE product_id = "
            f"{product} AND store_id = {store}"
        )
        with sqlite3.connect(":memory:") as db:
            db.execute(
                "CREATE TABLE stock (product_id INTEGER, store_id INTEGER, stock INTEGER)"
            )
            db.execute("CREATE TABLE users (username TEXT, password TEXT)")
            db.executemany(
                "INSERT INTO stock VALUES (?, ?, ?)",
                [(1, 1, 42), (1, 2, 17)],
            )
            db.executemany(
                "INSERT INTO users VALUES (?, ?)",
                [("administrator", ADMIN_PASSWORD), ("wiener", "peter")],
            )
            rows = db.execute(sql).fetchall()
        message = ", ".join(str(row[0]) for row in rows) or "0 units"
    except ET.ParseError:
        message = "Invalid XML document."
    except sqlite3.Error:
        message = "0 units"
    return web.Response(
        text=layout(home_body(), f"Stock check result: {message}"),
        content_type="text/html",
    )


async def login(request: web.Request) -> web.Response:
    global SOLVED
    data = await request.post()
    if data.get("username") == "administrator" and data.get("password") == ADMIN_PASSWORD:
        SOLVED = True
        return web.Response(text=layout(home_body(), "Logged in as administrator. Lab solved."), content_type="text/html")
    return web.Response(text=layout(home_body(), "Invalid credentials."), content_type="text/html")


async def interactions(request: web.Request) -> web.Response:
    rows = "".join(f"<li><b>{esc(item['type'])}</b> — <code>{esc(item['host'])}</code></li>" for item in INTERACTIONS)
    body = f"<section class='card'><h2>Interaction log</h2><p>This local collector models the callback that Burp Collaborator would display.</p><ol>{rows or '<li>No interaction captured yet.</li>'}</ol><a class='button' href='/'>Back to lab</a></section>"
    return web.Response(text=layout(body), content_type="text/html")


app = web.Application()
app.add_routes([
    web.get("/", visit),
    web.get("/product", visit),
    web.post("/visit", visit),
    web.post("/product/stock", check_stock),
    web.post("/login", login),
    web.get("/interactions.php", interactions),
])

web.run_app(app, host="0.0.0.0", port=80)
