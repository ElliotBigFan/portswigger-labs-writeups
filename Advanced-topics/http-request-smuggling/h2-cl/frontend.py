#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 FRONT-END — the H2.CL half of the lab.

 PortSwigger Web Security Academy
 Lab: "H2.CL request smuggling"  (PRACTITIONER)

 This is a REAL HTTP/2 server (hyper-h2) that DOWNGRADES incoming requests
 to HTTP/1.1 before forwarding them to the back-end — exactly like the lab's
 front-end.

 The vulnerability: the front-end copies request headers verbatim when
 downgrading and does NOT reconcile the Content-Length with the actual DATA
 frames. If the attacker sends:

     POST / HTTP/2
     Content-Length: 0      ← header says "no body"
     [ DATA frames containing a smuggled HTTP/1.1 prefix ]

 the downgraded HTTP/1.1 request is:

     POST / HTTP/1.1
     Content-Length: 0
     \r\n
     <DATA: the smuggled prefix>

 The back-end trusts Content-Length: 0 and treats the DATA as the START of
 the NEXT request on the same connection — the ambiguous-length desync.

   attacker (HTTP/2) ──►  frontend :3000  (this process, h2 server)
                           │  downgrade H2→H1, CL copied verbatim (unreconciled)
                           ▼
                         backend :3001  (HTTP/1.1, trusts the copied CL)
═══════════════════════════════════════════════════════════════════════════
"""

import os
import socket
import threading

import h2.config
import h2.connection
import h2.events
import h2.stream
from hpack import HeaderTuple

from http_io import BufConn, parse_head

# ⚠ VULNERABLE mirror of the lab's front-end: it downgrades HTTP/2 requests
# "even if they have an ambiguous length". hyper-h2 validates Content-Length
# against actual DATA frames per RFC 9113 — the real-life vulnerable front-end
# does NOT. So we neutralize that check: an attacker can send a Content-Length
# header that contradicts the DATA frames, and the downgrade copies the header
# verbatim (see downgrade()).
h2.stream.H2Stream._track_content_length = lambda self, length, end_stream: None
h2.stream.H2Stream._initialize_content_length = lambda self, headers: None

PORT = int(os.environ.get("PORT", "3000"))
BACKEND = os.environ.get("BACKEND_URL", "http://backend:3001")
CACHE_TTL = int(os.environ.get("CACHE_TTL", "60"))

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
    """Send on THIS client's back-end connection, consume ONE response."""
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


# ── H2 → H1 downgrade ──────────────────────────────────────────────────────
def downgrade(headers, body: bytes) -> bytes:
    """Build an HTTP/1.1 request from the HTTP/2 pseudo-headers + DATA.

    ⚠ VULNERABLE: the Content-Length header is copied VERBATIM; it is never
    compared with the actual DATA-frame length. An HTTP/2 request with
    `Content-Length: 0` and a non-empty DATA stream downgrades to an H1
    request that claims no body — the DATA becomes the next request.
    """
    method = path = authority = ""
    h1 = []
    for name, value in headers:
        name = name.decode() if isinstance(name, bytes) else name
        value = value.decode() if isinstance(value, bytes) else value
        if name == ":method":
            method = value
        elif name == ":path":
            path = value
        elif name == ":authority":
            authority = value
        elif name.startswith(":"):
            continue
        else:
            h1.append((name, value))

    host = authority or "localhost"
    req = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
    for name, value in h1:
        req += f"{name}: {value}\r\n"
    return req.encode("latin-1") + b"\r\n" + body


def beacon_frontend(front_conn_sock) -> BufConn:
    return None  # unused helper


# ── the h2 connection handler ──────────────────────────────────────────────
def handle(client):
    config = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    client.sendall(conn.data_to_send())

    # stream_id -> {"headers": [...], "body": bytearray}
    streams = {}
    shared_be = None   # ONE upstream connection for the whole H2 connection
    try:
        while True:
            data = client.recv(65535)
            if not data:
                break
            try:
                events = conn.receive_data(data)
            except Exception as e:  # noqa: BLE001
                print(f"[frontend] receive_data error: {type(e).__name__}: {e}")
                raise
            for event in events:
                if isinstance(event, h2.events.RequestReceived):
                    print(f"[frontend] stream {event.stream_id} RequestReceived")
                    streams[event.stream_id] = {
                        "headers": event.headers,
                        "body": bytearray(),
                    }
                elif isinstance(event, h2.events.DataReceived):
                    conn.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id)
                    streams.setdefault(event.stream_id, {"headers": [],
                                                         "body": bytearray()})
                    streams[event.stream_id]["body"] += event.data
                    print(f"[frontend] stream {event.stream_id} data +{len(event.data)}B")
                elif isinstance(event, h2.events.StreamEnded):
                    print(f"[frontend] stream {event.stream_id} ended")
                    stream = streams.get(event.stream_id)
                    if stream is not None:
                        if shared_be is None:
                            shared_be = new_bconn()
                        _serve_stream(client, conn, event.stream_id, stream,
                                      shared_be)
            client.sendall(conn.data_to_send())
    except (ConnectionError, socket.timeout, OSError, h2.exceptions.ProtocolError) as e:
        print(f"[frontend] conn closed: {type(e).__name__}: {e}")
    except Exception as e:  # noqa: BLE001
        import traceback
        print(f"[frontend] unexpected: {type(e).__name__}: {e}")
        traceback.print_exc()
    finally:
        if shared_be is not None:
            try:
                shared_be.close()
            except OSError:
                pass
        for stream in streams.values():
            pass
        try:
            client.close()
        except OSError:
            pass


def _serve_stream(client, conn, stream_id, stream, be):
    headers = stream["headers"]
    body = bytes(stream["body"])

    raw = downgrade(headers, body)
    print(f"[frontend] stream {stream_id}: forward {raw.split(b'\r\n',1)[0]!r} "
          f"body={len(body)}B")
    try:
        status, rheaders, rbody = forward(be, raw)
        print(f"[frontend] stream {stream_id}: got HTTP {status} body={len(rbody)}B")
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        return

    h2_headers = [(":status", str(status))]
    for k, v in rheaders.items():
        if k.lower() in ("transfer-encoding", "connection", "content-length"):
            continue
        h2_headers.append((k, v))
    try:
        if rbody:
            conn.send_headers(stream_id, h2_headers)
            conn.send_data(stream_id, rbody, end_stream=True)
        else:
            conn.send_headers(stream_id, h2_headers, end_stream=True)
        print(f"[frontend] stream {stream_id}: response queued")
    except Exception as e:  # noqa: BLE001
        print(f"[frontend] stream {stream_id}: send error {type(e).__name__}: {e}")


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    print(f"[frontend] HTTP/2 (h2) server on :{PORT} → downgrades to HTTP/1.1 → {BACKEND}")
    print("[frontend] Content-Length copied verbatim on downgrade (H2.CL sink)")
    while True:
        sock, _ = srv.accept()
        threading.Thread(target=handle, args=(sock,), daemon=True).start()


if __name__ == "__main__":
    main()