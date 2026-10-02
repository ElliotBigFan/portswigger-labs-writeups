#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 BACK-END — HTTP/1.1 origin for the H2.CL lab.

 The redirect sink: GET /resources → 302 Location: {scheme}://{Host}/resources/
 (Host header is attacker-controlled when smuggled).

 Target: the victim's browser imports /resources/js/tracking.js; a smuggled
 "GET /resources HTTP/1.1 Host: <exploit>" prefix makes that import return a
 302 to the exploit server, which serves alert(document.cookie).
═══════════════════════════════════════════════════════════════════════════
"""

import os
import socket
import threading

from http_io import BufConn, parse_head, read_body

PORT = int(os.environ.get("PORT", "3001"))
SCHEME = os.environ.get("REDIRECT_SCHEME", "http")


def http_response(status, headers, body=b""):
    hdrs = {"Content-Length": str(len(body)), "Connection": "keep-alive"}
    hdrs.update(headers)
    out = f"HTTP/1.1 {status} {_why(status)}\r\n"
    for k, v in hdrs.items():
        out += f"{k}: {v}\r\n"
    return out.encode("latin-1") + b"\r\n" + body


def _why(code):
    return {200: "OK", 302: "Found", 404: "Not Found"}.get(code, "OK")


def route(start, headers, body):
    method, path, _ = start.split(" ", 2)
    host = headers.get("host", "localhost")

    if method == "GET" and path == "/":
        return http_response(200, {"Content-Type": "text/html"},
                             page("Home", """
<p>Welcome. The lab's home page imports a JavaScript resource:</p>
<pre>&lt;script type="text/javascript" src="/resources/js/tracking.js"&gt;&lt;/script&gt;</pre>
<p><a href="/resources">Go to /resources (triggers a redirect)</a></p>""").encode())

    if method == "GET" and path == "/resources":
        # ⚠ VULNERABLE: redirect Location built from the (attacker-controllable)
        # Host header. A smuggled "GET /resources HTTP/1.1 Host: <exploit>"
        # makes the victim's next request (tracking.js import) redirect there.
        return http_response(302, {"Location": f"{SCHEME}://{host}/resources/",
                                   "Content-Type": "text/html"}, b"")

    if method == "GET" and path.startswith("/resources/"):
        return http_response(200, {"Content-Type": "application/octet-stream",
                                   "Cache-Control": "public, max-age=3600"},
                             b"fake static asset\n")

    if method == "GET" and path == "/hopefully404":
        return http_response(404, {"Content-Type": "text/html"}, b"smuggled 404")

    return http_response(404, {"Content-Type": "text/html"}, b"not found")


def page(title, body):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<link rel="stylesheet" href="/resources/css/labs.css">
</head><body><h1>Blog</h1>{body}</body></html>"""


def handle(conn):
    try:
        while True:
            head = conn.read_head()
            if not head:
                break
            start, headers = parse_head(head)
            body = read_body(conn, headers)
            print(f"[backend] {start}  host={headers.get('host')}")
            resp = route(start, headers, body)
            print(f"[backend]   >>> send {resp.split(b'\r\n',1)[0].decode()} "
                  f"body={len(resp.split(b'\r\n\r\n',1)[-1])}B")
            conn.sendall(resp)
    except (ConnectionError, socket.timeout, OSError, ValueError):
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(32)
    print(f"[backend] HTTP/1.1 origin on :{PORT} (redirect scheme {SCHEME})")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(BufConn(conn),), daemon=True).start()


if __name__ == "__main__":
    main()