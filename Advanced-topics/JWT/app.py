import base64
import hashlib
import hmac
import html
import json
import os
import time
from aiohttp import web
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

MODE = os.getenv("LAB_MODE", "public-key")
SOLVED = False
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC = KEY.public_key()
ISSUED = 0


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def public_pem() -> bytes:
    return PUBLIC.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def token(payload: dict, algorithm: str = "RS256", secret: bytes | None = None) -> str:
    header = {"typ": "JWT", "alg": algorithm}
    encoded = f"{b64(json.dumps(header, separators=(',', ':')).encode())}.{b64(json.dumps(payload, separators=(',', ':')).encode())}"
    if algorithm == "RS256":
        signature = KEY.sign(encoded.encode(), padding.PKCS1v15(), hashes.SHA256())
    else:
        signature = hmac.new(secret or public_pem(), encoded.encode(), hashlib.sha256).digest()
    return f"{encoded}.{b64(signature)}"


def decode(value: str) -> tuple[dict, dict, str]:
    head, body, signature = value.split(".")
    return json.loads(unb64(head)), json.loads(unb64(body)), signature


def verify(value: str) -> dict | None:
    try:
        header, payload, signature = decode(value)
        signing_input = ".".join(value.split(".")[:2]).encode()
        signature_bytes = unb64(signature)
        if header.get("alg") == "HS256":
            # Deliberate lab flaw: the RS256 public key is reused as an HMAC secret.
            expected = hmac.new(public_pem(), signing_input, hashlib.sha256).digest()
            if not hmac.compare_digest(expected, signature_bytes):
                return None
        elif header.get("alg") == "RS256":
            PUBLIC.verify(signature_bytes, signing_input, padding.PKCS1v15(), hashes.SHA256())
        else:
            return None
        return payload
    except Exception:
        return None


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def page(body: str, notice: str = "") -> str:
    title = "JWT authentication bypass via algorithm confusion" if MODE == "public-key" else "JWT authentication bypass via algorithm confusion with no exposed key"
    description = "The verifier trusts the token algorithm and exposes the RSA public key." if MODE == "public-key" else "The verifier trusts the token algorithm, but the public key is not exposed through a JWKS endpoint."
    message = f'<div class="notice">{esc(notice)}</div>' if notice else ""
    solved = "Solved" if SOLVED else "Not solved"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)}</title>
<style>body{{margin:0;background:#f3f6fb;color:#172033;font:15px/1.6 Segoe UI,Arial}}header{{background:#071b57;border-bottom:5px solid #ff6b35;color:#fff;padding:22px 7%;font-weight:800;letter-spacing:.08em}}main{{max-width:1120px;margin:auto;padding:34px 28px}}h1{{font-size:40px;line-height:1.12}}.tag{{background:#c51cff;color:#fff;padding:3px 10px;border-radius:7px;font-size:12px;font-weight:800}}.status{{float:right;background:#fff;border:1px solid #d8e1ef;border-radius:999px;padding:8px 17px;font-weight:700}}.done{{background:#071b57;color:#fff}}.grid{{display:grid;grid-template-columns:1fr 1fr;gap:20px}}.card{{background:#fff;border:1px solid #dce4f0;border-radius:16px;padding:24px;box-shadow:0 10px 28px #10254a0f}}label{{display:block;font-weight:700;margin:12px 0 6px}}input{{width:100%;border:1px solid #c9d4e5;border-radius:9px;padding:11px}}button,.button{{display:inline-block;margin-top:15px;background:#071b57;color:#fff;border:0;border-radius:9px;padding:11px 16px;cursor:pointer;font-weight:700;text-decoration:none}}pre{{overflow:auto;background:#101827;color:#d7e7ff;border-radius:10px;padding:16px;font:12px Consolas,monospace}}.notice{{margin:16px 0;padding:13px 16px;border-left:4px solid #ff6b35;background:#fff4ed}}@media(max-width:780px){{.grid{{grid-template-columns:1fr}}.status{{float:none;display:inline-block}}}}</style></head><body><header>⌁ SECURE SHOP LABS</header><main><span class="tag">EXPERT</span><span class="status {'done' if SOLVED else ''}">{'✓ ' if SOLVED else ''}{solved}</span><h1>{esc(title)}</h1><p>{esc(description)}</p>{message}{body}</main></body></html>"""


def home_body() -> str:
    global ISSUED
    issued = ""
    if ISSUED:
        issued = "<p>Latest token:</p><pre>" + esc(LAST_TOKEN) + "</pre>"
    jwks = "<a class='button' href='/jwks.json'>Open /jwks.json</a>" if MODE == "public-key" else "<p>There is intentionally no public key endpoint.</p>"
    return f"""<div class="grid"><section class="card"><h2>Account login</h2><p>Use the training account <code>wiener:peter</code> to obtain a valid RS256 token.</p><form method="post" action="/login"><label>Username</label><input name="username" value="wiener"><label>Password</label><input name="password" value="peter" type="password"><button>Log in</button></form>{issued}</section><section class="card"><h2>JWT surface</h2>{jwks}<p>Change the token subject to <code>administrator</code>, then request the admin panel.</p><a class='button' href='/my-account'>My account</a> <a class='button' href='/admin'>Open /admin</a></section></div>"""


LAST_TOKEN = ""


async def login(request: web.Request) -> web.Response:
    global ISSUED, LAST_TOKEN
    data = await request.post()
    if data.get("username") != "wiener" or data.get("password") != "peter":
        return web.Response(text=page(home_body(), "Invalid credentials."), content_type="text/html")
    ISSUED += 1
    LAST_TOKEN = token({"sub": "wiener", "iat": int(time.time()) + ISSUED})
    response = web.Response(text=page(home_body(), "Valid RS256 token issued."), content_type="text/html")
    response.set_cookie("session", LAST_TOKEN, httponly=False)
    return response


async def jwks(request: web.Request) -> web.Response:
    if MODE != "public-key":
        raise web.HTTPNotFound()
    numbers = PUBLIC.public_numbers()
    body = {
        "keys": [
            {
                "kty": "RSA",
                "e": b64(numbers.e.to_bytes(3, "big")),
                "n": b64(numbers.n.to_bytes(
                    (numbers.n.bit_length() + 7) // 8,
                    "big",
                )),
                "alg": "RS256",
                "use": "sig",
                "kid": "lab-key",
            }
        ]
    }
    return web.json_response(body)


async def admin(request: web.Request) -> web.Response:
    supplied = request.cookies.get("session", "")
    user = verify(supplied) if supplied else None
    if not user or user.get("sub") != "administrator":
        return web.Response(text=page("<section class='card'><h2>Access denied</h2><p>Administrator privileges are required.</p><a class='button' href='/'>Back</a></section>"), status=403, content_type="text/html")
    body = (
        "<section class='card'><h2>Admin panel</h2>"
        "<p>Authenticated as <b>administrator</b>.</p>"
        "<a class='button' href='/admin/delete?username=carlos'>"
        "Delete carlos</a></section>"
    )
    return web.Response(text=page(body, "Forged administrator token accepted."), content_type="text/html")


async def my_account(request: web.Request) -> web.Response:
    supplied = request.cookies.get("session", "")
    user = verify(supplied) if supplied else None
    if user is None:
        raise web.HTTPFound("/")
    return web.Response(
        text=page(
            "<section class='card'><h2>My account</h2>"
            f"<p>Signed in as {esc(user.get('sub', 'unknown'))}.</p></section>"
        ),
        content_type="text/html",
    )


async def delete_user(request: web.Request) -> web.Response:
    global SOLVED
    supplied = request.cookies.get("session", "")
    user = verify(supplied) if supplied else None
    if not user or user.get("sub") != "administrator":
        raise web.HTTPForbidden()
    if request.query.get("username") != "carlos":
        raise web.HTTPNotFound()
    SOLVED = True
    return web.Response(text=page(home_body(), "User carlos deleted. Lab solved."), content_type="text/html")


app = web.Application()
app.add_routes([
    web.get("/", lambda request: web.Response(
        text=page(home_body()), content_type="text/html"
    )),
    web.post("/login", login),
    web.get("/my-account", my_account),
    web.get("/jwks.json", jwks),
    web.get("/admin", admin),
    web.get("/admin/delete", delete_user),
])
web.run_app(app, host="0.0.0.0", port=80)
