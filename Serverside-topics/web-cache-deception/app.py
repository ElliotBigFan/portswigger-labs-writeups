#!/usr/bin/env python3
"""White-box recreation of PortSwigger's exact-match web cache deception lab."""

import html
import os
import posixpath
import re
import time
from pathlib import Path
from urllib.parse import unquote

from aiohttp import ClientSession, web
from yarl import URL


PORT = int(os.environ.get("PORT", "3000"))
CACHE_TTL = int(os.environ.get("CACHE_TTL", "45"))
EXPLOIT_ORIGIN = os.environ.get("EXPLOIT_ORIGIN", "http://localhost:8894")
ASSET_ROOT = Path(__file__).parent / "shared" / "assets"

SESSIONS = {
    "wiener": {
        "username": "wiener",
        "password": "peter",
        "email": "wiener@example.com",
        "csrf": "csrf-wiener",
    },
    "admin": {
        "username": "administrator",
        "password": "adminpass",
        "email": "admin@example.com",
        "csrf": "csrf-admin",
    },
}
CACHE = {}
STATE = {"solved": False}

PRODUCTS = [
    {
        "id": 1,
        "name": "3D Voice Assistants",
        "price": "$9.15",
        "rating": 3,
        "image": "voice-assistant.jpg",
    },
    {
        "id": 2,
        "name": "Your Virtual Journey Starts Here",
        "price": "$44.36",
        "rating": 1,
        "image": "castle-phone.jpg",
    },
    {
        "id": 3,
        "name": "Sprout More Brain Power",
        "price": "$82.17",
        "rating": 2,
        "image": "brussels-sprouts.jpg",
    },
    {
        "id": 4,
        "name": "Portable Hat",
        "price": "$43.22",
        "rating": 4,
        "image": "portable-hat.jpg",
    },
]


def current_user(request):
    return SESSIONS.get(request.cookies.get("session", ""))


def raw_path(request):
    return request.raw_path.split("?", 1)[0]


def cache_normalize(path):
    decoded = unquote(path).replace("\\", "/")
    parts = decoded.split("/")
    if len(parts) > 1 and ";" in parts[1]:
        parts[1] = parts[1].split(";", 1)[0]
        decoded = "/".join(parts)
    normalized = posixpath.normpath(decoded)
    return normalized if normalized.startswith("/") else "/" + normalized


def cache_key(request):
    query = request.query_string
    return cache_normalize(raw_path(request)) + (("?" + query) if query else "")


def cacheable(response):
    return response.status == 200 and response.headers.get("Cache-Control") == "public"


def cache_get(request):
    key = cache_key(request)
    entry = CACHE.get(key)
    if not entry:
        return None
    if time.time() - entry["stored_at"] > CACHE_TTL:
        CACHE.pop(key, None)
        return None
    return entry


def cache_store(request, response):
    if request.method != "GET" or not cacheable(response):
        return
    CACHE[cache_key(request)] = {
        "status": response.status,
        "headers": dict(response.headers),
        "body": (response.body or b"").decode("utf-8", "replace"),
        "stored_at": time.time(),
    }


def serve_cached(entry):
    response = web.Response(status=entry["status"], text=entry["body"])
    for name, value in entry["headers"].items():
        if name not in {"Content-Length", "X-Cache", "Age"}:
            response.headers[name] = value
    response.headers["X-Cache"] = "hit"
    response.headers["Age"] = str(int(time.time() - entry["stored_at"]))
    return response


@web.middleware
async def cache_middleware(request, handler):
    if request.method == "GET" and request.path not in {"/reset", "/simulate-victim"}:
        entry = cache_get(request)
        if entry:
            return serve_cached(entry)

        response = await handler(request)
        cache_store(request, response)
        if cacheable(response):
            response.headers["X-Cache"] = "miss"
        return response
    return await handler(request)


def layout(title, body, *, solved=False):
    solved_banner = ""
    if solved:
        solved_banner = "<div class='solved'>✓ Lab solved — the administrator email was changed.</div>"

    return f"""<!doctype html>
<html lang='en'>
<head>
  <meta charset='utf-8'>
  <meta name='viewport' content='width=device-width, initial-scale=1'>
  <title>{html.escape(title)}</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: #fff; color: #172b4d; font-family: Arial, sans-serif; }}
    .top-line {{ height: 4px; background: #ff6633; }}
    .site-header {{ border-bottom: 1px solid #d5dce1; background: #fff; }}
    .header-inner {{ position: relative; max-width: 1380px; margin: auto; min-height: 122px; padding: 10px 28px; display: flex; align-items: center; justify-content: flex-end; gap: 28px; }}
    .brand {{ position: absolute; left: 50%; transform: translateX(-50%); display: inline-flex; align-items: center; text-decoration: none; }}
    .brand img {{ width: 245px; height: 94px; object-fit: contain; object-position: center; }}
    nav {{ display: flex; align-items: center; gap: 28px; white-space: nowrap; }}
    nav a {{ color: #006da8; font-size: 18px; text-decoration: underline; }}
    nav a.exploit-link {{ background: #ee3d32; color: #fff; padding: 11px 17px; text-decoration: none; font-weight: 700; }}
    main {{ max-width: 1380px; margin: 34px auto 70px; padding: 0 28px; }}
    h1 {{ font-size: 28px; margin: 0 0 24px; }}
    h2 {{ margin-top: 0; }}
    a {{ color: #006da8; }}
    .hero {{ text-align: center; padding: 18px 0 34px; }}
    .hero h1 {{ font-size: 34px; margin-bottom: 8px; }}
    .hero p {{ color: #697984; font-size: 17px; }}
    .product-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 28px; }}
    .product-card {{ min-width: 0; }}
    .product-image {{ width: 100%; height: 220px; object-fit: cover; object-position: center; border: 1px solid #d9e0e4; border-radius: 5px; display: block; }}
    .product-card h2 {{ font-size: 19px; margin: 16px 0 8px; min-height: 44px; color: #172b4d; }}
    .rating {{ color: #ffad16; font-size: 26px; letter-spacing: 1px; white-space: nowrap; }}
    .rating .empty {{ color: #dfe6e9; }}
    .price {{ color: #172b4d; font-size: 21px; margin-left: 8px; vertical-align: 2px; }}
    .details-button, button {{ border: 0; background: #0d617f; color: #fff; padding: 13px 18px; font-size: 17px; font-weight: 700; cursor: pointer; }}
    .details-button {{ display: block; text-align: center; text-decoration: none; margin-top: 17px; }}
    .panel {{ border: 1px solid #ccd6dd; padding: 34px; max-width: 940px; margin: 0 auto; }}
    label {{ display: block; margin: 16px 0 7px; font-weight: 700; }}
    input {{ width: 100%; max-width: 540px; padding: 12px; border: 1px solid #aebbc4; font: inherit; }}
    .notice, .error, .solved {{ padding: 15px 18px; margin: 20px 0; }}
    .notice {{ background: #edf8f1; border-left: 5px solid #2e8b57; }}
    .error {{ background: #fff0ee; border-left: 5px solid #ee3d32; }}
    .solved {{ background: #eef8f1; border: 1px solid #2e8b57; color: #176b3b; font-weight: 700; }}
    .detail-layout {{ display: grid; grid-template-columns: minmax(0, 720px) 1fr; gap: 42px; align-items: start; }}
    .detail-image {{ width: 100%; height: 410px; object-fit: contain; border: 1px solid #d9e0e4; border-radius: 5px; background: #f7f8f9; }}
    .stock-form {{ display: flex; align-items: end; gap: 12px; margin-top: 28px; }}
    .stock-form label {{ margin: 0; flex: 1; }}
    .stock-form select {{ width: 100%; padding: 12px; border: 1px solid #aebbc4; font-size: 16px; }}
    .back-link {{ display: inline-block; margin-top: 28px; }}
    @media (max-width: 900px) {{ .product-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} .detail-layout {{ grid-template-columns: 1fr; }} }}
    @media (max-width: 620px) {{ .header-inner {{ align-items: flex-start; flex-direction: column; }} .brand {{ position: static; transform: none; align-self: center; }} nav {{ gap: 14px; flex-wrap: wrap; }} .product-grid {{ grid-template-columns: 1fr; }} .product-image {{ height: 240px; }} }}
  </style>
</head>
<body>
  <div class='top-line'></div>
  <header class='site-header'>
    <div class='header-inner'>
      <a class='brand' href='/'><img src='/assets/shop.svg' alt='We Like To Shop'></a>
      <nav>
        <a href='/'>Home</a>
        <a href='/login'>Log in</a>
        <a class='exploit-link' href='{html.escape(EXPLOIT_ORIGIN, quote=True)}' target='_blank'>Exploit server ↗</a>
      </nav>
    </div>
  </header>
  <main>{solved_banner}{body}</main>
</body>
</html>"""


def stars(rating):
    return "★" * rating + "<span class='empty'>" + "★" * (5 - rating) + "</span>"


def product_by_id(product_id):
    return next((item for item in PRODUCTS if item["id"] == product_id), PRODUCTS[0])


def product_card(product):
    return f"""<article class='product-card'>
  <img class='product-image' src='/assets/{html.escape(product['image'], quote=True)}' alt='{html.escape(product['name'])}'>
  <h2>{html.escape(product['name'])}</h2>
  <div class='rating'>{stars(product['rating'])}<span class='price'>{product['price']}</span></div>
  <a class='details-button' href='/product.php?productId={product['id']}'>View details</a>
</article>"""


async def home(request):
    cards = "".join(product_card(product) for product in PRODUCTS)
    body = f"""<section class='hero'>
  <h1>Featured products</h1>
  <p>Discover something unexpected from We Like To Shop.</p>
</section>
<section class='product-grid'>{cards}</section>"""
    return web.Response(text=layout("We Like To Shop", body), content_type="text/html")


async def product(request):
    try:
        product_id = int(request.query.get("productId", "1"))
    except ValueError:
        product_id = 1
    item = product_by_id(product_id)
    body = f"""<section class='detail-layout'>
  <img class='detail-image' src='/assets/{html.escape(item['image'], quote=True)}' alt='{html.escape(item['name'])}'>
  <div>
    <h1>{html.escape(item['name'])}</h1>
    <div class='rating'>{stars(item['rating'])}<span class='price'>{item['price']}</span></div>
    <p>Our carefully selected product is ready for your next adventure. Check its stock by location below.</p>
    <form class='stock-form' method='post' action='/product.php?productId={item['id']}'>
      <label>Store<select name='storeId'><option value='1'>London</option><option value='2'>Paris</option><option value='3'>New York</option></select></label>
      <button name='check' value='1'>Check stock</button>
    </form>
  </div>
</section>
<a class='back-link' href='/'>&lt; Return to list</a>"""
    return web.Response(text=layout(item["name"], body), content_type="text/html")


async def login(request):
    if request.method == "GET":
        body = """<section class='panel'><h1>Log in</h1>
<p>Use <code>wiener:peter</code> to access the training account.</p>
<form method='post'><label>Username</label><input name='username' value='wiener'>
<label>Password</label><input name='password' type='password' value='peter'>
<br><button>Log in</button></form></section>"""
        return web.Response(text=layout("Log in", body), content_type="text/html")

    data = await request.post()
    for key, user in SESSIONS.items():
        if data.get("username") == user["username"] and data.get("password") == user["password"]:
            response = web.HTTPFound("/my-account")
            response.set_cookie("session", key, httponly=True, samesite="Lax")
            return response
    return web.Response(text=layout("Log in", "<div class='error'>Invalid credentials</div>"), status=401)


def account_html(user, cached_variant):
    marker = "<div class='notice'><strong>Cached account variant:</strong> public cache.</div>" if cached_variant else ""
    return f"""<section class='panel'>
  <h1>My account</h1>
  <p>Logged in as <strong>{html.escape(user['username'])}</strong></p>
  {marker}
  <p>Email: <strong>{html.escape(user['email'])}</strong></p>
  <form method='post' action='/my-account/change-email'>
    <input type='hidden' name='csrf' value='{html.escape(user['csrf'])}'>
    <label>Email</label><input name='email' value='{html.escape(user['email'])}'>
    <br><button>Update email</button>
  </form>
</section>"""


async def account(request):
    user = current_user(request)
    if not user:
        return web.HTTPFound("/login")
    variant = raw_path(request).startswith("/my-account;")
    response = web.Response(text=layout("My account", account_html(user, variant)), content_type="text/html")
    response.headers["Cache-Control"] = "public" if variant else "private, no-store"
    return response


async def robots(request):
    if raw_path(request).startswith("/my-account;"):
        return await account(request)
    response = web.Response(text="User-agent: *\nDisallow: /my-account\n", content_type="text/plain")
    response.headers["Cache-Control"] = "public"
    return response


async def change_email(request):
    user = current_user(request)
    if not user:
        return web.Response(text="Authentication required", status=401)
    data = await request.post()
    if data.get("csrf") != user["csrf"]:
        return web.Response(text="Invalid CSRF token", status=403)
    email = data.get("email", "")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return web.Response(text="Invalid email", status=400)
    user["email"] = email
    if user["username"] == "administrator" and email != "admin@example.com":
        STATE["solved"] = True
    return web.Response(text=layout("Email updated", f"<div class='notice'>Email updated to {html.escape(email)}</div>", solved=STATE["solved"]), content_type="text/html")


async def reset(request):
    CACHE.clear()
    STATE["solved"] = False
    SESSIONS["admin"]["email"] = "admin@example.com"
    SESSIONS["wiener"]["email"] = "wiener@example.com"
    return web.HTTPFound("/")


async def status(request):
    return web.json_response({"solved": STATE["solved"], "cache_entries": len(CACHE)})


async def simulate_victim(request):
    target = request.query.get("target", "/")
    email = request.query.get("email", "attacker@example.com")
    if not target.startswith("/"):
        return web.json_response({"error": "target must be a local path"}, status=400)

    base = f"http://127.0.0.1:{PORT}"
    async with ClientSession(cookies={"session": "admin"}) as session:
        async with session.get(URL(base + target, encoded=True)) as victim_get:
            body = await victim_get.text()
            get_status = victim_get.status
        match = re.search(r"name=['\"]csrf['\"]\s+value=['\"]([^'\"]+)", body)
        if not match:
            return web.json_response({"error": "victim did not receive an account page", "status": get_status}, status=400)
        async with session.post(base + "/my-account/change-email", data={"csrf": match.group(1), "email": email}) as victim_post:
            post_status = victim_post.status
    return web.json_response({"victim_get": get_status, "victim_post": post_status, "solved": STATE["solved"]})


def build_app():
    app = web.Application(middlewares=[cache_middleware])
    app.router.add_static("/assets", str(ASSET_ROOT), name="assets")
    app.router.add_get("/", home)
    app.router.add_get("/login", login)
    app.router.add_post("/login", login)
    app.router.add_get("/product.php", product)
    app.router.add_post("/product.php", product)
    app.router.add_get("/my-account", account)
    app.router.add_get(r"/my-account{tail:.*}", account)
    app.router.add_post("/my-account/change-email", change_email)
    app.router.add_get("/robots.txt", robots)
    app.router.add_get("/reset", reset)
    app.router.add_get("/status", status)
    app.router.add_get("/simulate-victim", simulate_victim)
    return app


if __name__ == "__main__":
    web.run_app(build_app(), host="0.0.0.0", port=PORT)
