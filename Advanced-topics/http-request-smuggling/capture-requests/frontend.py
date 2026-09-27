#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 FRONT-END — the CL.TE half of the lab.

 PortSwigger Web Security Academy
 Lab: "Exploiting HTTP request smuggling to perform web cache poisoning"
 (EXPERT)

 An HTTP/1.1 reverse proxy with two deliberate properties:

   1. IT DOES NOT SUPPORT CHUNKED ENCODING.
      The request body is framed with Content-Length ONLY. A
      `Transfer-Encoding: chunked` header is forwarded verbatim but never
      used to frame — so a request carrying BOTH headers is split differently
      at the front-end (CL) and at the back-end (TE): the classic CL.TE
      desync.

   2. IT CACHES GET RESPONSES KEYED PURELY ON THE URL (path+query).
      Host and other headers are never part of the key. Cacheable responses
      (200/302, no Set-Cookie, no no-store) are stored and replayed with
      `X-Cache: hit|miss`, exactly like the lab's front-end cache.

 The proxy keeps ONE persistent keep-alive connection to the back-end and
 consumes exactly ONE response per forwarded request. Any response the
 back-end produces for a SMUGGLED (pre-pended, buffered) request therefore
 gets misassociated with the next innocent request going out on the same
 connection — and when that innocent request was a cacheable GET, the
 misassociated response is stored under its URL. That is the poisoning.

   victim/attacker  ──►  frontend :3000  (this process)
                          │  CL-only framing, URL-keyed cache
                          ▼
                        backend :3001  (TE-aware origin, separate process)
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

CACHE = {}            # key -> {"status","headers","body","stored_at"}
BCONN = None          # the single persistent back-end connection
BCONN_LOCK = threading.Lock()


def backend_addr():
    hp = BACKEND.split("://", 1)[1]
    host, _, port = hp.partition(":")
    return host, int(port or 80)


def get_bconn():
    global BCONN
    if BCONN is None:
        sock = socket.create_connection(backend_addr(), timeout=10)
        sock.settimeout(15)
        BCONN = BufConn(sock)
    return BCONN


def forward(raw_request: bytes):
    """Send a request on the shared back-end connection, consume exactly ONE
    response, and return (status, headers, body)."""
    global BCONN
    with BCONN_LOCK:
        try:
            conn = get_bconn()
            conn.sendall(raw_request)
            head = conn.read_head()
            status, headers = parse_head(head)
            body = _read_resp_body(conn, headers)
            if body is None:
                raise ConnectionError("backend framing error")
            return int(status.split(" ")[1]), headers, body
        except (ConnectionError, socket.timeout, OSError, ValueError):
            # Back-end connection is desynced/dead → drop it and re-raise.
            if BCONN is not None:
                BCONN.close()
            BCONN = None
            raise


def _read_resp_body(conn, headers):
    """Read one response body using the framing a NORMAL server uses
    (CL, else chunked). Returns bytes, or None on framing error."""
    te = headers.get("transfer-encoding", "")
    if "chunked" in te.lower():
        return conn.read_chunked()
    cl = headers.get("content-length")
    if cl:
        return conn.read_exact(int(cl))
    return b""


# ── client-side reading: CL only (the front-end does NOT support chunked) ─
def read_client_request(conn):
    head = conn.read_head()
    if not head:
        return None
    _, headers = parse_head(head)
    body = b""
    if "content-length" in headers:
        body = conn.read_exact(int(headers["content-length"]))
    return head + b"\r\n\r\n" + body


# ── cache ──────────────────────────────────────────────────────────────────
def cache_key(request_line):
    parts = request_line.split(" ")
    return parts[1] if len(parts) >= 2 else request_line


def cache_get(key):
    e = CACHE.get(key)
    if not e:
        return None
    if time.time() - e["stored_at"] > CACHE_TTL:
        CACHE.pop(key, None)
        return None
    return e


def cache_put(key, status, headers, body):
    if status not in (200, 302):
        return
    if "set-cookie" in headers or "no-store" in headers.get("cache-control", ""):
        return
    CACHE[key] = {"status": status, "headers": headers, "body": body,
                  "stored_at": time.time()}


def render_cached(e, hit):
    resp = (
        f"HTTP/1.1 {e['status']} {_why(e['status'])}\r\n"
        f"Content-Length: {len(e['body'])}\r\n"
        f"Cache-Control: {CACHEABLE_CTRL}\r\n"
        f"X-Cache: {'hit' if hit else 'miss'}\r\n"
    )
    skip = {"content-length", "transfer-encoding", "connection", "x-cache", "age"}
    for k, v in e["headers"].items():
        if k.lower() not in skip:
            resp += f"{k}: {v}\r\n"
    if hit:
        resp += f"Age: {int(time.time() - e['stored_at'])}\r\n"
    resp += "Connection: keep-alive\r\n\r\n"
    return resp.encode("latin-1") + e["body"]


def _why(code):
    return {200: "OK", 302: "Found", 400: "Bad Request", 404: "Not Found"}.get(code, "OK")


# ── per-client handler ─────────────────────────────────────────────────────
def handle(client):
    conn = BufConn(client)
    try:
        while True:
            raw = read_client_request(conn)
            if raw is None:
                break
            line, _ = parse_head(raw.split(b"\r\n\r\n", 1)[0])
            method, _, _ = line.partition(" ")
            key = cache_key(line)

            # non-cacheable / non-GET → pass through, CL rewritten
            if method.upper() != "GET":
                try:
                    status, rheaders, body = forward(raw)
                except (ConnectionError, socket.timeout, OSError, ValueError):
                    break
                out = (
                    f"HTTP/1.1 {status} {_why(status)}\r\nContent-Length: {len(body)}\r\n"
                )
                for k, v in rheaders.items():
                    if k.lower() not in ("content-length", "transfer-encoding", "connection", "x-cache", "age"):
                        out += f"{k}: {v}\r\n"
                client.sendall((out + "\r\n\r\n").encode("latin-1") + body)
                continue

            # GET /reset → flush the cache (lab convenience, like the CDN purge)
            if key == "/reset":
                CACHE.clear()
                ok = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                client.sendall(ok)
                continue

            entry = cache_get(key)
            if entry is not None:
                client.sendall(render_cached(entry, hit=True))
                continue

            try:
                status, rheaders, body = forward(raw)
            except (ConnectionError, socket.timeout, OSError, ValueError):
                break

            cache_put(key, status, rheaders, body)
            e2 = cache_get(key)
            if e2 is not None:
                client.sendall(render_cached(e2, hit=False))
                continue

            # not cacheable → pass through
            out = (
                f"HTTP/1.1 {status} {_why(status)}\r\nContent-Length: {len(body)}\r\n"
            )
            for k, v in rheaders.items():
                if k.lower() not in ("content-length", "transfer-encoding", "connection", "x-cache", "age"):
                    out += f"{k}: {v}\r\n"
            client.sendall((out + "\r\n\r\n").encode("latin-1") + body)
    except (ConnectionError, socket.timeout, OSError):
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    print(f"[frontend] CL-only proxy + URL-keyed cache on :{PORT} → {BACKEND}")
    print("[frontend] Transfer-Encoding is IGNORED (no chunked support)")
    while True:
        sock, _ = srv.accept()
        threading.Thread(target=handle, args=(sock,), daemon=True).start()


if __name__ == "__main__":
    main()