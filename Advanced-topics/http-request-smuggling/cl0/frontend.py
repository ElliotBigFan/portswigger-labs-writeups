#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 FRONT-END — the CL.0 half of the lab.

 PortSwigger Web Security Academy
 Lab: "CL.0 request smuggling"  (PRACTITIONER)

 An HTTP/1.1 reverse proxy with three properties:

   1. IT FRAMES EVERY REQUEST BODY BY Content-Length (normal behaviour), and
      opens ONE persistent keep-alive connection to the back-end PER client
      connection. This mirrors how the lab is attacked: "send the sequence in
      a single connection" — attacker request + follow-up on the same client
      connection go to the same origin connection, which is what lets the
      buffered body bytes become the next request.

   2. IT BLOCKS /admin* from external clients ("only available to local
      users"). Direct requests to /admin get a 403 and are never forwarded,
      so the attacker must SMUGGLE the admin request past us.

   3. It serves cached GET responses keyed on the URL (X-Cache hit/miss),
      mirroring the cache in front of the original lab. The cache is shared
      across connections, but the upstream connection is NOT — so each attack
      attempt starts from a clean origin connection (like restarting the lab).

 The CL.0 DESYNC needs no header trickery: Content-Length is accurate. The
 back-end simply ignores Content-Length on some endpoints (static
 /resources/*), so the body of one request is treated as the start of the
 NEXT request on the same connection. The front-end then misassociates the
 second response with the innocent follow-up request.

   victim/attacker  ──►  frontend :3000  (this process)
                          │  CL framing, /admin block, URL-keyed cache
                          ▼
                        backend :3001  (ignores CL on /resources/*)
═══════════════════════════════════════════════════════════════════════════
"""

import os
import socket
import threading
import time

from http_io import BufConn, parse_head

PORT = int(os.environ.get("PORT", "3000"))
BACKEND = os.environ.get("BACKEND_URL", "http://backend:3001")
CACHE_TTL = int(os.environ.get("CACHE_TTL", "60"))
CACHEABLE_CTRL = "public, max-age=3600"

CACHE = {}
CACHE_LOCK = threading.Lock()


def backend_addr():
    hp = BACKEND.split("://", 1)[1]
    host, _, port = hp.partition(":")
    return host, int(port or 80)


def new_bconn():
    sock = socket.create_connection(backend_addr(), timeout=10)
    sock.settimeout(15)
    return BufConn(sock)


def forward(conn: BufConn, raw_request: bytes):
    """Send on THIS client's back-end connection and consume ONE response."""
    conn.sendall(raw_request)
    head = conn.read_head()
    status, headers = parse_head(head)
    body = _read_resp_body(conn, headers)
    return int(status.split(" ")[1]), headers, body


def _read_resp_body(conn, headers):
    te = headers.get("transfer-encoding", "")
    if "chunked" in te.lower():
        return conn.read_chunked()
    cl = headers.get("content-length")
    if cl:
        return conn.read_exact(int(cl))
    return b""


def read_client_request(conn):
    head = conn.read_head()
    if not head:
        return None
    _, headers = parse_head(head)
    body = b""
    if "content-length" in headers:
        body = conn.read_exact(int(headers["content-length"]))
    return head + b"\r\n\r\n" + body


def cache_key(line):
    parts = line.split(" ")
    return parts[1] if len(parts) >= 2 else line


def cache_get(key):
    with CACHE_LOCK:
        e = CACHE.get(key)
        if not e:
            return None
        if time.time() - e["stored_at"] > CACHE_TTL:
            CACHE.pop(key, None)
            return None
        # shallow copy so callers can mutate headers safely
        return {"status": e["status"], "headers": dict(e["headers"]),
                "body": e["body"], "stored_at": e["stored_at"]}


def cache_put(key, status, headers, body):
    # Cache only static assets under /resources (like the lab's "cache certain
    # responses"). Never cache dynamic pages: a misassociated admin response
    # must not poison the cache under "/" (that would break the lab flow).
    if not key.startswith("/resources"):
        return
    if status not in (200, 302):
        return
    if "set-cookie" in headers or "no-store" in headers.get("cache-control", ""):
        return
    with CACHE_LOCK:
        CACHE[key] = {"status": status, "headers": headers, "body": body,
                      "stored_at": time.time()}


def render_cached(e, hit):
    resp = (f"HTTP/1.1 {e['status']} {_why(e['status'])}\r\n"
            f"Content-Length: {len(e['body'])}\r\n"
            f"Cache-Control: {CACHEABLE_CTRL}\r\n"
            f"X-Cache: {'hit' if hit else 'miss'}\r\n")
    skip = {"content-length", "transfer-encoding", "connection", "x-cache", "age"}
    for k, v in e["headers"].items():
        if k.lower() not in skip:
            resp += f"{k}: {v}\r\n"
    if hit:
        resp += f"Age: {int(time.time() - e['stored_at'])}\r\n"
    resp += "Connection: keep-alive\r\n\r\n"
    return resp.encode("latin-1") + e["body"]


def _why(code):
    return {200: "OK", 302: "Found", 403: "Forbidden", 404: "Not Found"}.get(code, "OK")


def handle(client):
    conn = BufConn(client)
    be = None
    try:
        while True:
            raw = read_client_request(conn)
            if raw is None:
                break
            line, _ = parse_head(raw.split(b"\r\n\r\n", 1)[0])
            parts = line.split(" ")
            method = parts[0]
            path = parts[1] if len(parts) > 1 else "/"

            # ⚠ Admin block: external clients cannot reach /admin directly.
            if method.upper() == "GET" and path.startswith("/admin"):
                client.sendall(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 27\r\n\r\n"
                    b"Admin interface is local-only")
                continue

            key = cache_key(line)

            if method.upper() == "GET" and path == "/reset":
                with CACHE_LOCK:
                    CACHE.clear()
                client.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                continue

            if method.upper() == "GET":
                entry = cache_get(key)
                if entry is not None:
                    client.sendall(render_cached(entry, hit=True))
                    continue

            # open this connection's own upstream (per client connection)
            if be is None:
                be = new_bconn()
            try:
                status, rheaders, body = forward(be, raw)
            except (ConnectionError, socket.timeout, OSError, ValueError):
                try:
                    be.close()
                except OSError:
                    pass
                be = new_bconn()
                status, rheaders, body = forward(be, raw)

            if method.upper() == "GET":
                cache_put(key, status, rheaders, body)
                e2 = cache_get(key)
                if e2 is not None:
                    client.sendall(render_cached(e2, hit=False))
                    continue

            out = (f"HTTP/1.1 {status} {_why(status)}\r\n"
                   f"Content-Length: {len(body)}\r\n")
            for k, v in rheaders.items():
                if k.lower() not in ("content-length", "transfer-encoding", "connection", "x-cache", "age"):
                    out += f"{k}: {v}\r\n"
            client.sendall((out + "\r\n\r\n").encode("latin-1") + body)
    except (ConnectionError, socket.timeout, OSError):
        pass
    finally:
        if be is not None:
            try:
                be.close()
            except OSError:
                pass
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    print(f"[frontend] CL-only proxy + URL-keyed cache on :{PORT} → {BACKEND}")
    print("[frontend] /admin* is blocked for external clients (local-only)")
    print("[frontend] per-client upstream connection (each attack starts clean)")
    while True:
        sock, _ = srv.accept()
        threading.Thread(target=handle, args=(sock,), daemon=True).start()


if __name__ == "__main__":
    main()