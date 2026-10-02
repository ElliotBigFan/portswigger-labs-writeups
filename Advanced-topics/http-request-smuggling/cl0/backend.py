#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 BACK-END — the CL.0 half of the lab (the origin server).

 PortSwigger Web Security Academy
 Lab: "CL.0 request smuggling"  (PRACTITIONER)

 The vulnerability: for requests to STATIC/under-/resources endpoints the
 back-end IGNORES the Content-Length header — it treats each request as
 complete right after the headers (as if Content-Length were 0). It responds
 and leaves whatever body bytes followed in the connection buffer. When the
 next request arrives on the SAME keep-alive connection, those buffered bytes
 are parsed as the START of that next request. Because the front-end DOES
 honor Content-Length, the two servers disagree: CL.0 desync.

 Exploit path (mirrors the lab):
   1. POST /resources/...  body = "GET /hopefully404 HTTP/1.1\r\nFoo: x"
      → back-end answers the POST normally, leaves the body bytes buffered.
   2. An innocent follow-up request is answered with the response of the
      SMUGGLED prefix (e.g. 404 for /hopefully404).
   3. Re-target the smuggled prefix at /admin → the back-end (which has no
      admin block; that's the front-end's job) answers the admin panel.
   4. Smuggle GET /admin/delete?username=carlos → carlos deleted (solved).

 The /admin panel is served by the back-end; the FRONT-END blocks direct
 external access, which is why the attacker must smuggle past it.
═══════════════════════════════════════════════════════════════════════════
"""

import os
import socket
import threading
from urllib.parse import parse_qs

from http_io import BufConn, parse_head, read_body

PORT = int(os.environ.get("PORT", "3001"))

# Which path prefixes trigger the CL.0 behaviour (ignore Content-Length).
# The lab's hint: "requests for static files under /resources" are prime
# candidates for CL.0 desync.
CL0_PREFIXES = ("/resources",)

USERS = ["wiener", "carlos", "peter"]
deleted = set()


def is_cl0(path):
    return path.startswith(CL0_PREFIXES)


def read_request(conn):
    """Read head; body framing DEPENDS ON THE PATH:
    • /resources/* → Content-Length is IGNORED (CL.0 sink): body bytes are
      simply left in the buffer to become the next request.
    • everything else → normal CL/TE framing."""
    head = conn.read_head()
    if not head:
        return None
    start, headers = parse_head(head)
    path = start.split(" ")[1] if len(start.split(" ")) > 1 else "/"
    if is_cl0(path):
        return start, headers, b"***CL0-IGNORED***", True
    body = read_body(conn, headers)
    return start, headers, body, False


def http_response(status, headers, body=b""):
    hdrs = {"Content-Length": str(len(body)), "Connection": "keep-alive"}
    hdrs.update(headers)
    out = f"HTTP/1.1 {status} {_why(status)}\r\n"
    for k, v in hdrs.items():
        out += f"{k}: {v}\r\n"
    return out.encode("latin-1") + b"\r\n" + body


def _why(code):
    return {200: "OK", 302: "Found", 403: "Forbidden", 404: "Not Found"}.get(code, "OK")


def page(title, body):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<link rel="stylesheet" href="/resources/css/labs.css">
</head><body><h1>Blog</h1><p><a href="/">Home</a> · <a href="/admin">Admin</a></p>{body}
</body></html>"""


def route(start, headers, body, cl0):
    method, path, _ = start.split(" ", 2)

    if method == "GET" and path == "/":
        solved = ""
        if "carlos" in deleted:
            solved = '<div class="solved">Congratulations, you solved the lab!(carlos deleted)</div>'
        return http_response(200, {"Content-Type": "text/html"},
                             page("Home",
                                  f"{solved}<p>Welcome. Users: {', '.join(USERS)}</p>").encode())

    if method == "GET" and path.startswith("/admin"):
        # ⚠ The admin panel lives on the back-end. The FRONT-END blocks
        # external access; only a smuggled request can reach it.
        if "delete" in path:
            q = parse_qs(path.split("?", 1)[1]) if "?" in path else {}
            name = (q.get("username") or [""])[0]
            if name in USERS:
                deleted.add(name)
                return http_response(200, {"Content-Type": "text/html"},
                                     page("Admin", f"<p>User {name} deleted.</p>").encode())
            return http_response(404, {"Content-Type": "text/html"}, b"no such user")
        rows = "".join(f'<tr><td>{u}</td>'
                       f'<td><a href="/admin/delete?username={u}">Delete</a></td></tr>'
                       for u in USERS)
        return http_response(200, {"Content-Type": "text/html"},
                             page("Admin", f"<table border=1>{rows}</table>").encode())

    if method == "POST" and is_cl0(path):
        # ⚠ CL.0 SINK: we answered everything already? No — one response, and
        # body bytes (the smuggled prefix) remain in the connection buffer.
        return http_response(200, {"Content-Type": "text/html"}, b"ok (cl0)")

    if method == "GET" and path.startswith("/resources"):
        return http_response(200, {"Content-Type": "application/octet-stream",
                                   "Cache-Control": "public, max-age=3600"},
                             b"fake static asset\n")

    if method == "GET" and path == "/hopefully404":
        return http_response(404, {"Content-Type": "text/html"}, b"smuggled 404")

    return http_response(404, {"Content-Type": "text/html"}, b"not found")


def handle(conn):
    try:
        while True:
            req = read_request(conn)
            if req is None:
                break
            start, headers, body, cl0 = req
            print(f"[backend] {start}  host={headers.get('host')}  cl0={cl0}")
            conn.sendall(route(start, headers, body, cl0))
    except (ConnectionError, socket.timeout, OSError, ValueError):
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(32)
    print(f"[backend] CL.0-aware origin on :{PORT}")
    print(f"[backend] ignoring Content-Length on: {', '.join(CL0_PREFIXES)}")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(BufConn(conn),), daemon=True).start()


if __name__ == "__main__":
    main()