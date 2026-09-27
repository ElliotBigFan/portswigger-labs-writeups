#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 BACK-END — the TE half of the lab (the origin server).

 PortSwigger Web Security Academy
 Lab: "Exploiting HTTP request smuggling to perform web cache poisoning"
 (EXPERT)

 Properties that make the CL.TE desync possible:

   1. IT SUPPORTS CHUNKED ENCODING.
      If `Transfer-Encoding: chunked` is present it is honoured and the
      Content-Length ignored. The front-end frames by CL, the back-end by
      TE → the two disagree about where a request ends (request smuggling).

   2. THE "NEXT POST" REDIRECT IS BUILT FROM THE HOST HEADER (vulnerable).
      GET /post/next?postId=N → 302  Location: {scheme}://{Host}/post?postId=N+1
      The Host header comes verbatim from the request — including a Host
      smuggled in by an attacker — so the Location is attacker-controlled.

   3. KEEP-ALIVE + BUFFERING.
      The connection stays open and unread bytes stay in the buffer, so a
      smuggled request is executed on the SAME connection as the next
      innocent request.

 The victim flow: browser opens a blog post → clicks "Next post" →
 /post/next → 302 with Location built from Host.
═══════════════════════════════════════════════════════════════════════════
"""

import os
import socket
import threading

from http_io import BufConn, parse_head, read_body

PORT = int(os.environ.get("PORT", "3001"))
SCHEME = os.environ.get("REDIRECT_SCHEME", "http")  # the real lab uses https

POSTS = {i: f"Understanding server-side request smuggling — part {i}" for i in range(1, 11)}


def read_request(conn):
    head = conn.read_head()
    if not head:
        return None
    start, headers = parse_head(head)
    body = read_body(conn, headers)   # back-end honours chunked encoding
    return start, headers, body


def http_response(status, headers, body=b""):
    hdrs = {"Content-Length": str(len(body)), "Connection": "keep-alive"}
    hdrs.update(headers)
    out = f"HTTP/1.1 {status} {_why(status)}\r\n"
    for k, v in hdrs.items():
        out += f"{k}: {v}\r\n"
    return out.encode("latin-1") + b"\r\n" + body


def _why(code):
    return {200: "OK", 302: "Found", 404: "Not Found", 400: "Bad Request"}.get(code, "OK")


def page(title, body):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<link rel="stylesheet" href="/resources/css/labs.css">
<script type="text/javascript" src="/resources/js/tracking.js"></script>
</head><body><h1>Blog</h1>{body}<p><a href="/">Home</a></p></body></html>"""


def route(start, headers, body):
    method, path, _ = start.split(" ", 2)
    host = headers.get("host", "localhost")

    if method == "GET" and path == "/":
        posts = "".join(
            f'<li><a href="/post?postId={i}">{p}</a></li>' for i, p in POSTS.items()
        )
        return http_response(200, {"Content-Type": "text/html"},
                             page("Blog", f"<h2>Posts</h2><ul>{posts}</ul>").encode())

    if method == "GET" and path.startswith("/post") and not path.startswith("/post/next"):
        pid = 1
        if "postId=" in path:
            pid = int(path.split("postId=")[1].split("&")[0] or 1)
        title = POSTS.get(pid, f"Post {pid}")
        return http_response(200, {"Content-Type": "text/html"},
                             page(title, f"<p>{title}</p><p><a href=\"/post/next?postId={pid}\">Next post →</a></p>").encode())

    if method == "GET" and path.startswith("/post/next"):
        # ⚠ VULNERABLE: redirect Location built from the (attacker-controllable)
        # Host header. A smuggled GET can set Host to the exploit server; the
        # front-end then caches this 302 under the URL the VICTIM requested
        # (its cache key is the victim's path, not the smuggled one).
        pid = 1
        if "postId=" in path:
            pid = int(path.split("postId=")[1].split("&")[0] or 1) + 1
        loc = f"{SCHEME}://{host}/post?postId={pid}"
        return http_response(302, {"Location": loc, "Content-Type": "text/html"}, b"")

    if method == "GET" and path == "/resources/js/tracking.js":
        return http_response(200, {"Content-Type": "application/javascript",
                                   "Cache-Control": "public, max-age=3600"},
                             b"console.log('real tracking.js');\n")

    if method == "GET" and path == "/resources/css/labs.css":
        return http_response(200, {"Content-Type": "text/css"}, b"body{font-family:sans-serif}")

    return http_response(404, {"Content-Type": "text/html"}, b"not found")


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


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(32)
    print(f"[backend] TE-aware origin on :{PORT} (redirect scheme {SCHEME})")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(BufConn(conn),), daemon=True).start()


if __name__ == "__main__":
    main()