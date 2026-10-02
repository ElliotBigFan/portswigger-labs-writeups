#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 FRONT-END — the H2.TE half of the lab.

 PortSwigger Web Security Academy
 Lab: "Response queue poisoning via H2.TE request smuggling"  (PRACTITIONER)

 A real HTTP/2 server (hyper-h2) that DOWNGRADES to HTTP/1.1. The flaw:

   An HTTP/2 request may carry an ordinary header `Transfer-Encoding:
   chunked` (a legal header name/space in H2, though it should be ignored).
   When downgrading we copy it verbatim AND forward the DATA frames as the
   H1 body. The back-end honours Transfer-Encoding: chunked, so:

       POST /x HTTP/1.1
       Host: ...
       Transfer-Encoding: chunked
       [chunked body: "0\r\n\r\n" then a smuggled HTTP/1.1 request]

   The back-end dechunks, stops at the 0-chunk, and parses the rest as the
   NEXT request — response queue poisoning (the same admin-cookie capture as
   the CRLF lab, but via TE instead of CRLF).

   Note: the attacker here doesn't need to send the raw chunked bytes over
   H2 — the DATA frames ARE the bytes after the headers, and we append them
   to the downgraded H1 request (so "0\r\n\r\n<smuggled>" is delivered as-is).

   attacker (HTTP/2) ──►  frontend :3000  (this process)
                           │  downgrade H2→H1, TE header copied verbatim
                           ▼
                         backend :3001  (HTTP/1.1, dechunks, shared upstream)
═══════════════════════════════════════════════════════════════════════════
"""

import os
import socket
import threading

import h2.config
import h2.connection
import h2.events
import h2.stream as _h2s

# lab front-end: does NOT validate lengths / transfer-encoding semantics
_h2s.H2Stream._track_content_length = lambda self, length, end_stream: None
_h2s.H2Stream._initialize_content_length = lambda self, headers: None

from http_io import BufConn, parse_head

PORT = int(os.environ.get("PORT", "3000"))
BACKEND = os.environ.get("BACKEND_URL", "http://backend:3001")


def backend_addr():
    hp = BACKEND.split("://", 1)[1]
    host, _, port = hp.partition(":")
    return host, int(port or 80)


def new_bconn():
    sock = socket.create_connection(backend_addr(), timeout=10)
    sock.settimeout(15)
    return BufConn(sock)


def _read_resp_body(conn, headers):
    te = headers.get("transfer-encoding", "")
    if "chunked" in te.lower():
        return conn.read_chunked()
    cl = headers.get("content-length")
    if cl:
        return conn.read_exact(int(cl))
    return b""


def downgrade(headers, body):
    """H2 → H1. The Transfer-Encoding header (if present) is copied verbatim
    and the DATA frames are appended as the H1 body — the back-end sees a
    chunked request and dechunks, leaving any smuggled bytes for the next
    request."""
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


def handle(client):
    config = h2.config.H2Configuration(
        client_side=False, header_encoding="utf-8",
        validate_inbound_headers=False, normalize_inbound_headers=False)
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    client.sendall(conn.data_to_send())

    streams = {}
    shared_be = None
    try:
        while True:
            data = client.recv(65535)
            if not data:
                break
            events = conn.receive_data(data)
            for event in events:
                if isinstance(event, h2.events.RequestReceived):
                    print(f"[frontend] stream {event.stream_id} RequestReceived")
                    streams[event.stream_id] = {"headers": event.headers,
                                                "body": bytearray()}
                elif isinstance(event, h2.events.DataReceived):
                    conn.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id)
                    streams.setdefault(event.stream_id, {"headers": [],
                                                         "body": bytearray()})
                    streams[event.stream_id]["body"] += event.data
                    print(f"[frontend] stream {event.stream_id} data +{len(event.data)}B")
                elif isinstance(event, h2.events.StreamEnded):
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
        try:
            client.close()
        except OSError:
            pass


def _serve_stream(client, conn, stream_id, stream, be):
    raw = downgrade(stream["headers"], bytes(stream["body"]))
    print(f"[frontend] stream {stream_id}: forward {raw.split(b'\r\n',1)[0]!r} "
          f"raw={len(raw)}B")
    try:
        be.sendall(raw)
        head = be.read_head()
        status, rheaders = parse_head(head)
        rbody = _read_resp_body(be, rheaders)
        status = int(status.split(" ")[1])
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
    if rbody:
        conn.send_headers(stream_id, h2_headers)
        conn.send_data(stream_id, rbody, end_stream=True)
    else:
        conn.send_headers(stream_id, h2_headers, end_stream=True)


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    print(f"[frontend] HTTP/2 server on :{PORT} → H1 downgrade → {BACKEND}")
    print("[frontend] Transfer-Encoding copied verbatim (H2.TE sink)")
    while True:
        sock, _ = srv.accept()
        threading.Thread(target=handle, args=(sock,), daemon=True).start()


if __name__ == "__main__":
    main()