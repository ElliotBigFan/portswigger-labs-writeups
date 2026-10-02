#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
 FRONT-END — the "HTTP/2 request splitting via CRLF injection" half.

 PortSwigger Web Security Academy
 Lab: "HTTP/2 request splitting via CRLF injection"  (PRACTITIONER)

 A real HTTP/2 server (hyper-h2) that DOWNGRADES incoming requests to
 HTTP/1.1. Two properties make the desync possible:

   1. FAILS TO SANITIZE INCOMING HEADER VALUES.
      An HTTP/2 header value may contain raw CR/LF bytes. hyper-h2 actually
      rejects those (RFC 9113) — the vulnerable front-end does NOT. We
      therefore neutralize hyper-h2's inbound validation, exactly like the
      lab's front-end ("fails to adequately sanitize incoming headers").

   2. APPENDS "\r\n\r\n" WHEN DOWNGRADING.
      After building "GET /x HTTP/1.1\r\nHost: ...\r\n<header>: <value>",
      the downgrade adds the final CRLFCRLF. A header value of
      "bar\r\n\r\nGET /x HTTP/1.1\r\nHost: <target>" therefore ENDS the
      current header block early: the part after the first \r\n\r\n is a
      COMPLETE smuggled request the back-end executes next — response queue
      poisoning.

   attacker (HTTP/2) ──►  frontend :3000  (this process)
                           │  downgrade H2→H1, naive CRLF in header values
                           ▼
                         backend :3001  (HTTP/1.1, shared upstream connection)
═══════════════════════════════════════════════════════════════════════════
"""

import os
import socket
import threading

import h2.config
import h2.connection
import h2.events
import hyperframe.frame
# neutralize header-value validation (lab front-end fails to sanitize)
import h2.connection as _h2c
import h2.stream as _h2s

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


def downgrade(headers):
    """Build an HTTP/1.1 request from H2 pseudo-headers.

    ⚠ The attacker can put CRLF inside an ordinary header's value. We copy
    the value verbatim (no sanitization) and append the final \r\n\r\n, so:
        GET /x HTTP/1.1\r\nHost: ...\r\nfoo: bar\r\n\r\nGET /x HTTP/1.1\r\nHost: X\r\n\r\n
    → the back-end sees TWO requests; the second is the smuggled prefix.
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
    # ⚠ the final CRLFCRLF completes the header block — CRLF in a value
    # above has already ended it (if the attacker injected it).
    return req.encode("latin-1") + b"\r\n"


def handle(client):
    config = h2.config.H2Configuration(
        client_side=False, header_encoding="utf-8",
        validate_inbound_headers=False,   # lab: fails to sanitize incoming headers
        normalize_inbound_headers=False)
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
            try:
                events = conn.receive_data(data)
            except Exception as e:  # noqa: BLE001
                print(f"[frontend] receive_data error: {type(e).__name__}: {e}")
                raise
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
    raw = downgrade(stream["headers"])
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
    # surface Set-Cookie (the admin's stolen cookie!)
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
    print("[frontend] header values not sanitized; CRLF injection possible")
    while True:
        sock, _ = srv.accept()
        threading.Thread(target=handle, args=(sock,), daemon=True).start()


if __name__ == "__main__":
    main()