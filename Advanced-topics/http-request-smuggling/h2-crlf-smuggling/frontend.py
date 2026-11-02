#!/usr/bin/env python3
"""Vulnerable HTTP/2 front-end for the H2 CRLF smuggling lab.

Terminates HTTP/2 and downgrades each request to HTTP/1.1 on a **shared**
back-end connection (keep-alive). The crucial bug: header **values** are
written verbatim into the downgraded request. HTTP/2 allows `\r\n` inside a
header value (hpack does not validate), so an attacker can inject
`\r\nTransfer-Encoding: chunked` into a header value — the back-end then sees
a chunked body even though the front-end sent a Content-Length body. This is
the classic **H2.CL / H2.TE desync via CRLF in header value**.

The shared back-end connection means a smuggled request in the chunked body
is parsed as the NEXT request on that connection — hitting the next victim.
"""
import os
import socket
import sys
import threading

import h2.connection
import h2.config
import h2.events

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '6400'))
BACKEND_HOST = os.environ.get('BACKEND_HOST', '127.0.0.1')
BACKEND_PORT = int(os.environ.get('BACKEND_PORT', '6410'))

def log(*a):
    print('[frontend]', *a, file=sys.stderr, flush=True)

# One shared back-end connection guarded by a lock (models a connection pool
# of size 1 so the smuggled request lands on the SAME socket).
# _be_buf holds any leftover bytes from previous pipelined reads (smuggled
# response prefixes) so the next request on the shared connection sees them.
_be_lock = threading.Lock()
_be_sock = None
_be_buf = b''

def get_backend():
    global _be_sock
    with _be_lock:
        if _be_sock is None:
            s = socket.create_connection((BACKEND_HOST, BACKEND_PORT), timeout=10)
            _be_sock = s
        return _be_sock

def build_http1_request(method, path, headers, body):
    """Downgrade to HTTP/1.1. Header names AND values are written verbatim —
    this is the vulnerability (CRLF in header value passes through).

    If a header value contains CRLF, the injected line (e.g.
    'Transfer-Encoding: chunked') becomes a real header on the wire, and the
    front-end also appends its own Content-Length — producing a CL.TE
    desync on the back-end.
    """
    lines = [f'{method} {path} HTTP/1.1\r\n']
    has_cl = False
    for h in headers:
        name = h[0] if isinstance(h, (tuple, list)) else h[0]
        value = h[1] if isinstance(h, (tuple, list)) else h[1]
        if isinstance(name, bytes):
            name = name.decode('latin-1')
        if isinstance(value, bytes):
            value = value.decode('latin-1')
        lname = name.lower()
        if lname == 'content-length':
            has_cl = True
        # VULNERABLE: verbatim, CRLF in value is NOT stripped
        lines.append(f'{name}: {value}\r\n')
    # Front-end always appends its own Content-Length for the body it has.
    # When the attacker also injected 'Transfer-Encoding: chunked' via CRLF,
    # the back-end sees BOTH CL and TE -> classic CL.TE desync.
    if body:
        lines.append(f'Content-Length: {len(body)}\r\n')
    lines.append('\r\n')
    head = ''.join(lines).encode('latin-1')
    return head + (body or b'')

def read_one_response(sock, buf):
    """Read exactly one HTTP/1.1 response from the back-end, starting with buf.
    Returns (full_response_bytes, remaining_buf) so the caller can keep
    any pipelined extra bytes (smuggled responses) in the buffer."""
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return buf, b''
        buf += chunk
    head, _, rest = buf.partition(b'\r\n\r\n')
    cl = None
    te_chunked = False
    for line in head.split(b'\r\n')[1:]:
        if b':' in line:
            k, _, v = line.partition(b':')
            k = k.strip().lower()
            if k == b'content-length':
                try:
                    cl = int(v.strip())
                except ValueError:
                    pass
            if k == b'transfer-encoding' and b'chunked' in v.lower():
                te_chunked = True
    if te_chunked:
        while b'0\r\n\r\n' not in rest and b'0\n\n' not in rest:
            chunk = sock.recv(65536)
            if not chunk:
                break
            rest += chunk
        # find end of chunked body: last 0\r\n\r\n
        idx = rest.rfind(b'0\r\n\r\n')
        if idx == -1:
            idx = rest.rfind(b'0\n\n')
            end = idx + 3
        else:
            end = idx + 5
        consumed = head + b'\r\n\r\n' + rest[:end]
        leftover = rest[end:]
        return consumed, leftover
    if cl is not None:
        while len(rest) < cl:
            chunk = sock.recv(65536)
            if not chunk:
                break
            rest += chunk
        consumed = head + b'\r\n\r\n' + rest[:cl]
        leftover = rest[cl:]
        return consumed, leftover
    # no CL/TE: response is just the headers
    return head + b'\r\n\r\n', rest


def drain_extra(sock, leftover):
    """After a response, check if more pipelined responses are already in the
    buffer or arrive shortly (smuggled response). Returns all extra bytes."""
    extra = leftover
    sock.settimeout(2)
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            extra += chunk
    except (socket.timeout, OSError):
        pass
    finally:
        sock.settimeout(10)
    return extra

def parse_h2_headers(header_list):
    """Convert h2 header list to [(name, value)] with pseudo-headers first."""
    out = []
    for h in header_list:
        name = h[0] if isinstance(h, (tuple, list)) else h[0]
        value = h[1] if isinstance(h, (tuple, list)) else h[1]
        if isinstance(name, bytes):
            name = name.decode('latin-1')
        if isinstance(value, bytes):
            value = value.decode('latin-1')
        out.append((name, value))
    return out

def handle_client(conn_sock, addr):
    # client_side=False: we are the SERVER. h2 4.x sends SETTINGS via initiate_connection().
    config = h2.config.H2Configuration(
        client_side=False,
        header_encoding='latin-1',
        validate_inbound_headers=False,   # allow CRLF bytes in header values (the vuln)
        normalize_inbound_headers=False,  # keep original case, don't reject
    )
    conn = h2.connection.H2Connection(config=config)

    stream_bodies = {}   # stream_id -> bytes
    stream_headers = {}  # stream_id -> list
    stream_methods = {}  # stream_id -> str
    stream_paths = {}    # stream_id -> str

    try:
        # h2 4.x server: initiate_connection() queues our SETTINGS frame,
        # send it immediately, THEN loop reading the client preface + frames.
        conn.initiate_connection()
        out = conn.data_to_send()
        if out:
            conn_sock.sendall(out)
        while True:
            data = conn_sock.recv(65536)
            if not data:
                break
            events = conn.receive_data(data)
            out = conn.data_to_send()
            if out:
                conn_sock.sendall(out)
            for ev in events:
                if isinstance(ev, h2.events.RequestReceived):
                    sid = ev.stream_id
                    stream_bodies[sid] = b''
                    stream_headers[sid] = ev.headers
                    hdrs = parse_h2_headers(ev.headers)
                    method = '?'
                    path = '/'
                    for n, v in hdrs:
                        if n == ':method':
                            method = v
                        elif n == ':path':
                            path = v
                    stream_methods[sid] = method
                    stream_paths[sid] = path
                    if ev.stream_ended:
                        _process(conn, conn_sock, sid, method, path,
                                 stream_headers[sid], b'')
                elif isinstance(ev, h2.events.DataReceived):
                    sid = ev.stream_id
                    stream_bodies[sid] = stream_bodies.get(sid, b'') + ev.data
                    conn.acknowledge_received_data(ev.flow_controlled_length, sid)
                    out = conn.data_to_send()
                    if out:
                        conn_sock.sendall(out)
                    if ev.stream_ended:
                        _process(conn, conn_sock, sid, stream_methods.get(sid, 'GET'),
                                 stream_paths.get(sid, '/'), stream_headers[sid],
                                 stream_bodies[sid])
                elif isinstance(ev, h2.events.StreamEnded):
                    sid = ev.stream_id
                    if sid in stream_headers and sid not in stream_methods:
                        pass  # already handled
                elif isinstance(ev, h2.events.StreamReset):
                    pass
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    return
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            conn_sock.close()
        except OSError:
            pass

def _process(conn, conn_sock, sid, method, path, headers, body):
    global _be_buf
    # Strip pseudo-headers, keep the rest (including cookie etc.)
    real_headers = [(n, v) for n, v in parse_h2_headers(headers)
                    if not n.startswith(':')]
    raw = build_http1_request(method, path, real_headers, body)
    log(f'stream {sid}: downgraded {method} {path!r} body={len(body)}B')
    global _be_sock
    try:
        with _be_lock:
            be = get_backend()
            be.sendall(raw)
            resp, _be_buf = read_one_response(be, _be_buf)
            # Do NOT drain extra here: after a CL.TE desync the leftover bytes
            # in _be_buf are the SMUGGLED request's response (or the next
            # victim request still pending). Keep _be_buf for the next call so
            # the smuggled bytes are consumed as the next response on the
            # shared connection — exactly like a real front-end pool would.
            extra = b''
    except (ConnectionError, OSError) as e:
        log(f'backend error on stream {sid}: {e}')
        # On a desynced/shared connection a timeout or abort just means the
        # back-end is still waiting for more body bytes (the smuggled prefix
        # swallowed the next request). Drop the dead socket, reconnect, and
        # replay this request on a FRESH connection so the client still gets
        # a well-formed response.
        with _be_lock:
            try:
                if _be_sock is not None:
                    _be_sock.close()
            except OSError:
                pass
            _be_sock = None
            _be_buf = b''
        try:
            be = get_backend()
            be.sendall(raw)
            resp, _be_buf = read_one_response(be, b'')
            extra = b''
        except (ConnectionError, OSError) as e2:
            log(f'reconnect failed: {e2}')
            resp = b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n'
            extra = b''

    # Combine the main response with any smuggled extra response bytes so the
    # client receives everything (the smuggled response carries the leak).
    full = resp + extra
    if extra:
        log(f'stream {sid}: TUNNELLED extra {len(extra)} bytes appended')

    # Parse the HTTP/1.1 response back into an HTTP/2 response
    head, _, resp_body = full.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    status_line = lines[0] if lines else b'HTTP/1.1 502 Bad Gateway'
    try:
        status_code = int(status_line.split(b' ')[1])
    except (IndexError, ValueError):
        status_code = 502
    resp_headers = [(b':status', str(status_code).encode())]
    for line in lines[1:]:
        if b':' in line:
            k, _, v = line.partition(b':')
            resp_headers.append((k.strip().lower(), v.strip()))
    try:
        conn.send_headers(sid, resp_headers, end_stream=False)
        if resp_body:
            conn.send_data(sid, resp_body, end_stream=False)
        conn.end_stream(sid)
        out = conn.data_to_send()
        if out:
            conn_sock.sendall(out)
    except (ConnectionError, OSError, Exception) as e:
        log(f'stream {sid} send error: {e}')

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', LISTEN_PORT))
    srv.listen(64)
    log(f'vulnerable H2 frontend listening on :{LISTEN_PORT} -> backend {BACKEND_HOST}:{BACKEND_PORT}')
    while True:
        c, addr = srv.accept()
        threading.Thread(target=handle_client, args=(c, addr), daemon=True).start()

if __name__ == '__main__':
    main()
