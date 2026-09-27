#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 BACK-END — the TE half of the lab (the origin server).

 PortSwigger Web Security Academy
 Lab: "Exploiting HTTP request smuggling to capture other users' requests"
 (PRACTITIONER)

 Properties that make the CL.TE capture primitive possible:

   1. IT SUPPORTS CHUNKED ENCODING (TE wins over CL) — same framing split as
      the sibling "web cache poisoning" lab (frontend: CL only; backend: TE).

   2. THE COMMENT FORM STORES THE RAW REQUEST BODY.
      POST /post/comment reads its body using Content-Length like a normal
      server. When a SMUGGLED comment request declares a LARGER Content-Length
      than the body the attacker actually sent, the back-end keeps reading the
      missing bytes from the connection — those bytes are the START OF THE
      NEXT (victim's) REQUEST, including its Cookie header. The whole thing is
      stored as the comment body and rendered on the blog post.

   3. KEEP-ALIVE + BUFFERING — the same connection serves the victim's request
      after the attacker's, so the capture works without any extra request.

 The victim flow: logs in (session cookie), visits a blog post, posts a
 comment; the first ~400 bytes of that request become the tail of the
 attacker's stored comment.

 The comment field is the LAST body parameter on purpose (see the official
 solution: "shuffle the body parameters so the comment parameter occurs
 last") so everything after it — including the victim's line/headers — lands
 in the stored comment text.
═══════════════════════════════════════════════════════════════════════════
"""

import os
import secrets
import socket
import threading
from urllib.parse import parse_qs, unquote_plus

from http_io import BufConn, parse_head, read_body

PORT = int(os.environ.get("PORT", "3001"))
SCHEME = os.environ.get("REDIRECT_SCHEME", "http")  # the real lab uses https

# ── Accounts ───────────────────────────────────────────────────────────────
USERS = {
    "wiener": "peter",
    "carlos": secrets.token_urlsafe(9),   # victim's password is irrelevant here
}
VICTIM_COOKIE = os.environ.get("VICTIM_COOKIE", "capture-victim")

POSTS = {i: f"Understanding server-side request smuggling — part {i}" for i in range(1, 11)}

# ── State ──────────────────────────────────────────────────────────────────
# In-memory copies of the "database". The comment capture primitive requires
# the stored body to be buffered across requests, so state is shared.
SESSIONS = {}      # sid -> username
CSRF = {}          # sid -> token
COMMENTS = []      # list of dicts {post_id, name, comment}
VICTIM = {"username": "carlos", "sid": VICTIM_COOKIE}

# The victim is ALREADY logged in and browsing (their session cookie exists).
# This mirrors the lab's simulated victim: you capture this cookie, then use
# it at /my-account to become carlos.
SESSIONS[VICTIM["sid"]] = VICTIM["username"]
CSRF[VICTIM["sid"]] = secrets.token_urlsafe(24)


def current_user(headers):
    sid = None
    for c in headers.get("cookie", "").split(";"):
        c = c.strip()
        if c.startswith("session="):
            sid = c[len("session="):]
    if sid and sid in SESSIONS:
        return SESSIONS[sid]
    return None


def http_response(status, headers, body=b""):
    hdrs = {"Content-Length": str(len(body)), "Connection": "keep-alive"}
    hdrs.update(headers)
    out = f"HTTP/1.1 {status} {_why(status)}\r\n"
    for k, v in hdrs.items():
        out += f"{k}: {v}\r\n"
    return out.encode("latin-1") + b"\r\n" + body


def _why(code):
    return {200: "OK", 302: "Found", 400: "Bad Request", 404: "Not Found"}.get(code, "OK")


def esc(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;").replace("'", "&#39;"))


def page(title, body, extra=""):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<link rel="stylesheet" href="/resources/css/labs.css">
{extra}
</head><body><h1>Blog</h1>
<nav><a href="/">Home</a> <a href="/login">Log in</a> <a href="/my-account">My account</a></nav>
{body}</body></html>"""


# ── routes ─────────────────────────────────────────────────────────────────
def route(start, headers, body):
    method, path, _ = start.split(" ", 2)
    host = headers.get("host", "localhost")

    if method == "GET" and path == "/":
        posts = "".join(
            f'<li><a href="/post?postId={i}">{p}</a></li>' for i, p in POSTS.items()
        )
        return http_response(200, {"Content-Type": "text/html"},
                             page("Blog", f"<h2>Posts</h2><ul>{posts}</ul>").encode())

    if method == "GET" and path == "/login":
        return http_response(200, {"Content-Type": "text/html"},
                             page("Log in", """
<form method="POST" action="/login">
<label>Username</label><input type="text" name="username">
<label>Password</label><input type="password" name="password">
<button>Log in</button></form>
<p>Demo account: wiener / peter</p>""").encode())

    if method == "POST" and path == "/login":
        data = parse_qs(body.decode("latin-1"))
        u = (data.get("username") or [""])[0]
        p = (data.get("password") or [""])[0]
        if USERS.get(u) == p:
            sid = secrets.token_hex(16)
            SESSIONS[sid] = u
            CSRF[sid] = secrets.token_urlsafe(24)
            return http_response(302, {"Location": "/my-account",
                                       "Set-Cookie": f"session={sid}; HttpOnly"})
        return http_response(302, {"Location": "/login"})

    if method == "GET" and path == "/my-account":
        user = current_user(headers)
        if not user:
            return http_response(302, {"Location": "/login"})
        solved = ""
        if user == VICTIM["username"]:
            solved = '<p class="solved">Congratulations, you solved the lab!(logged in as carlos)</p>'
        return http_response(200, {"Content-Type": "text/html"},
                             page("My account",
                                  f"<h2>My account</h2><p>Your username is: <b>{esc(user)}</b></p>{solved}").encode())

    if method == "GET" and path.startswith("/post"):
        pid = 1
        if "postId=" in path:
            pid = int(path.split("postId=")[1].split("&")[0] or 1)
        title = POSTS.get(pid, f"Post {pid}")
        user = current_user(headers)
        csrf_field = ""
        if user:
            token = CSRF.get(current_user(headers) and _sid_of(headers), "") or _token_for(user, headers)
            csrf_field = f'<input type="hidden" name="csrf" value="{token}">'
        comments = "".join(
            f'<div class="comment"><b>{esc(c["name"])}:</b><pre>{esc(c["comment"])}</pre></div>'
            for c in COMMENTS if c["post_id"] == pid
        )
        form = ""
        if user:
            form = f"""
<form method="POST" action="/post/comment">
{csrf_field}
<input type="hidden" name="postId" value="{pid}">
<label>Name</label><input type="text" name="name">
<label>Email</label><input type="text" name="email">
<label>Website</label><input type="text" name="website">
<label>Comment</label><textarea name="comment"></textarea>
<button>Post Comment</button></form>"""
        return http_response(200, {"Content-Type": "text/html"},
                             page(title,
                                  f"<p>{title}</p>{comments}{form}"
                                  f"<p><a href=\"/post/next?postId={pid}\">Next post →</a></p>").encode())

    if method == "GET" and path.startswith("/post/next"):
        pid = 1
        if "postId=" in path:
            pid = int(path.split("postId=")[1].split("&")[0] or 1)
        loc = f"{SCHEME}://{host}/post?postId={pid + 1}"
        return http_response(302, {"Location": loc}, b"")

    if method == "POST" and path == "/post/comment":
        # ⚠ THE CAPTURE SINK.
        # body came from read_body() which read Content-Length bytes. If the
        # smuggled request declared a LARGER Content-Length, the tail of the
        # body is actually the beginning of the next (victim) request.
        # We store the WHOLE body verbatim inside the comment field.
        data = parse_qs(body.decode("latin-1", "replace"))
        csrf_ok = False
        sid = _sid_of(headers)
        if sid and CSRF.get(sid) and (data.get("csrf") or [""])[0] == CSRF[sid]:
            csrf_ok = True
        if not csrf_ok:
            return http_response(400, {}, b"Invalid CSRF token")
        pid = int((data.get("postId") or ["1"])[0])
        name = (data.get("name") or ["anonymous"])[0]
        # Everything after `comment=` — including any smuggled/captured bytes
        # from the next request — becomes the comment text. The official
        # solution requires the comment param to be LAST in the body.
        comment = (data.get("comment") or [""])[0]
        COMMENTS.append({"post_id": pid, "name": name, "comment": comment})
        return http_response(302, {"Location": f"/post?postId={pid}"})

    if method == "GET" and path == "/resources/js/tracking.js":
        return http_response(200, {"Content-Type": "application/javascript",
                                   "Cache-Control": "public, max-age=3600"},
                             b"console.log('real tracking.js');\n")

    if method == "GET" and path == "/resources/css/labs.css":
        return http_response(200, {"Content-Type": "text/css"}, b"body{font-family:sans-serif}")

    if method == "GET" and path == "/simulate-victim":
        # HELPER: plant the victim's session cookie in YOUR browser so you can
        # "become" the victim after recovering their cookie (see /my-account).
        return http_response(302, {"Location": "/",
                                   "Set-Cookie": f"session={VICTIM['sid']}; HttpOnly"})

    if method == "GET" and path == "/reset":
        COMMENTS.clear()
        return http_response(200, {}, b"ok")

    return http_response(404, {"Content-Type": "text/html"}, b"not found")


def _token_for(user, headers):
    sid = _sid_of(headers)
    if sid and sid in CSRF:
        return CSRF[sid]
    return ""


def _sid_of(headers):
    for c in headers.get("cookie", "").split(";"):
        c = c.strip()
        if c.startswith("session="):
            return c[len("session="):]
    return None


def handle(conn):
    try:
        while True:
            req = read_request(conn)
            if req is None:
                break
            start, headers, body = req
            print(f"[backend] {start}  host={headers.get('host')}")
            conn.sendall(route(start, headers, body))
    except (ConnectionError, socket.timeout, OSError, ValueError):
        pass
    finally:
        conn.close()


def read_request(conn):
    head = conn.read_head()
    if not head:
        return None
    start, headers = parse_head(head)
    body = read_body(conn, headers)   # back-end honours chunked encoding
    return start, headers, body


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(32)
    print(f"[backend] TE-aware origin on :{PORT} (redirect scheme {SCHEME})")
    print(f"[backend] victim session cookie: {VICTIM['sid']} (username carlos)")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(BufConn(conn),), daemon=True).start()


if __name__ == "__main__":
    main()