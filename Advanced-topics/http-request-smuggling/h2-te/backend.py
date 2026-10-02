#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 BACK-END — shared HTTP/1.1 origin for the two "response queue poisoning"
 HTTP/2 labs (CRLF splitting and H2.TE).

 Features:
   • /admin requires a valid ADMIN session cookie (attacker steals it).
   • /admin/delete?username=carlos deletes carlos (solved).
   • /x and /hopefully404 always 404 — used to "poison the response queue".
   • An admin bot logs in every ADMIN_INTERVAL seconds (its 302 + new
     Set-Cookie session lands in the shared response queue, which the
     attacker captures via the smuggle).
   • The queue attack: the attacker smuggles a request to a 404 endpoint;
     the NEXT response on the shared connection (often the admin's 302) is
     then attributed to the attacker's second request — response queue
     poisoning.

 The response queue is implemented by making EVERY upstream connection
 (front-end→back-end) carry the admin bot's requests too: the bot loops over
 the active upstream sockets and posts a login on each one, so whichever
 connection the attacker poisoned is also the one carrying the admin's 302.
═══════════════════════════════════════════════════════════════════════════
"""

import os
import socket
import threading
import time
import secrets
from urllib.parse import parse_qs

from http_io import BufConn, parse_head, read_body

PORT = int(os.environ.get("PORT", "3001"))
ADMIN_INTERVAL = int(os.environ.get("ADMIN_INTERVAL", "10"))
ADMIN_USER = os.environ.get("ADMIN_USER", "administrator")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin-rocks")

USERS = ["wiener", "carlos", "peter", ADMIN_USER]
ADMIN_SESSIONS = set()          # session cookie values that pass /admin
CONNECTIONS = []                # active BufConn objects (for the admin bot)
CONNECTIONS_LOCK = threading.Lock()
carlos_deleted = False


def http_response(status, headers, body=b""):
    hdrs = {"Content-Length": str(len(body)), "Connection": "keep-alive"}
    hdrs.update(headers)
    out = f"HTTP/1.1 {status} {_why(status)}\r\n"
    for k, v in hdrs.items():
        out += f"{k}: {v}\r\n"
    return out.encode("latin-1") + b"\r\n" + body


def _why(code):
    return {200: "OK", 302: "Found", 403: "Forbidden", 404: "Not Found"}.get(code, "OK")


def sid_of(headers):
    for c in headers.get("cookie", "").split(";"):
        c = c.strip()
        if c.startswith("session="):
            return c[len("session="):]
    return None


def page(title, body):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<link rel="stylesheet" href="/resources/css/labs.css">
</head><body><h1>Blog</h1><p><a href="/">Home</a> · <a href="/admin">Admin</a></p>{body}
</body></html>"""


def route(start, headers, body):
    global carlos_deleted
    method, path, _ = start.split(" ", 2)
    host = headers.get("host", "localhost")

    if method == "GET" and path == "/":
        solved = ' <div class="solved">Congratulations, you solved the lab!</div>' if carlos_deleted else ""
        return http_response(200, {"Content-Type": "text/html"},
                             page("Home", f"<p>Welcome.</p>{solved}").encode())

    if method == "GET" and path == "/login":
        form = ('<form method="POST" action="/login">'
                '<label>Username</label><input name="username">'
                '<label>Password</label><input type="password" name="password">'
                '<button>Log in</button></form>')
        return http_response(200, {"Content-Type": "text/html"}, page("Login", form).encode())

    if method == "POST" and path == "/login":
        data = parse_qs(body.decode("latin-1"))
        u = (data.get("username") or [""])[0]
        p = (data.get("password") or [""])[0]
        if u == ADMIN_USER and p == ADMIN_PASS:
            new_sid = "admin-" + secrets.token_hex(8)
            ADMIN_SESSIONS.add(new_sid)
            # 302 + Set-Cookie → the response queue-poisoning target
            return http_response(302, {"Location": "/my-account",
                                       "Set-Cookie": f"session={new_sid}; HttpOnly"})
        return http_response(302, {"Location": "/login"})

    if method == "GET" and path == "/my-account":
        sid = sid_of(headers)
        if sid in ADMIN_SESSIONS:
            return http_response(200, {"Content-Type": "text/html"},
                                 page("My account", "<p>Your username is: <b>administrator</b></p>").encode())
        return http_response(302, {"Location": "/login"})

    if method == "GET" and path.startswith("/admin"):
        sid = sid_of(headers)
        if sid not in ADMIN_SESSIONS:
            return http_response(403, {"Content-Type": "text/html"}, b"forbidden")
        if path.startswith("/admin/delete"):
            q = parse_qs(path.split("?", 1)[1]) if "?" in path else {}
            name = (q.get("username") or [""])[0]
            if name == "carlos":
                carlos_deleted = True
                return http_response(200, {"Content-Type": "text/html"},
                                     page("Admin", "<p>carlos deleted!</p>").encode())
            return http_response(404, {}, b"no such user")
        rows = "".join(f'<tr><td>{u}</td>'
                       f'<td><a href="/admin/delete?username={u}">Delete</a></td></tr>'
                       for u in USERS)
        return http_response(200, {"Content-Type": "text/html"},
                             page("Admin", f"<table border=1>{rows}</table>").encode())

    # 404 endpoints for the response-queue technique
    if method in ("GET", "POST") and path in ("/x", "/hopefully404"):
        return http_response(404, {"Content-Type": "text/html"}, b"404 queued")

    if method == "GET" and path.startswith("/resources"):
        return http_response(200, {"Content-Type": "application/octet-stream",
                                   "Cache-Control": "public, max-age=3600"},
                             b"fake static\n")

    return http_response(404, {"Content-Type": "text/html"}, b"not found")


# ── admin activity: like the lab, an admin user logs in periodically via the
# SHARED upstream connection (the front-end reuses one connection). We model
# that with a ghost 302 (login + Set-Cookie) injected into every active
# upstream connection every ADMIN_INTERVAL seconds — the attacker's poisoned
# response queue then surfaces this 302 to whoever asks next.
def admin_ghost_timer():
    while True:
        time.sleep(ADMIN_INTERVAL)
        with CONNECTIONS_LOCK:
            targets = list(CONNECTIONS)
        new_sid = "admin-" + secrets.token_hex(8)
        ADMIN_SESSIONS.add(new_sid)
        ghost = http_response(302, {"Location": "/my-account",
                                    "Set-Cookie": f"session={new_sid}; HttpOnly"})
        for conn in targets:
            try:
                conn.sock.sendall(ghost)
                print(f"[admin] injected 302 session={new_sid} on an upstream connection")
            except OSError:
                pass


def handle(conn):
    with CONNECTIONS_LOCK:
        CONNECTIONS.append(conn)
    try:
        while True:
            head = conn.read_head()
            if not head:
                break
            start, headers = parse_head(head)
            body = read_body(conn, headers)
            print(f"[backend] {start}  host={headers.get('host')}")
            resp = route(start, headers, body)
            print(f"[backend]   >>> {resp.split(b'\r\n',1)[0].decode()}")
            conn.sendall(resp)
    except (ConnectionError, socket.timeout, OSError, ValueError):
        pass
    finally:
        with CONNECTIONS_LOCK:
            if conn in CONNECTIONS:
                CONNECTIONS.remove(conn)
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(32)
    print(f"[backend] HTTP/1.1 origin on :{PORT} (admin={ADMIN_USER}, "
          f"bot interval={ADMIN_INTERVAL}s)")
    threading.Thread(target=admin_ghost_timer, daemon=True).start()
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(BufConn(conn),), daemon=True).start()


if __name__ == "__main__":
    main()