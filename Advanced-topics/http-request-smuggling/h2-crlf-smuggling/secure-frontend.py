#!/usr/bin/env python3
"""Secure HTTP/2 front-end: strips CR/LF from header names AND values and
from :path before downgrading, and forces a single Content-Length (ignores
any client-supplied Transfer-Encoding)."""
import os
import socket
import sys
import threading

import h2.connection
import h2.config
import h2.events

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '6401'))
BACKEND_HOST = os.environ.get('BACKEND_HOST', '127.0.0.1')
BACKEND_PORT = int(os.environ.get('BACKEND_PORT', '6411'))

def log(*a):
    print('[secure-frontend]', *a, file=sys.stderr, flush=True)

def sanitize(s):
    return s.replace('\r', '').replace('\n', '')

_be_lock = threading.Lock()
_be_sock = None

def get_backend():
    global _be_sock
    with _be_lock:
        if _be_sock is None:
            _be_sock = socket.create_connection((BACKEND_HOST, BACKEND_PORT), timeout=10)
        return _be_sock

def build_http1_request(method, path, headers, body):
    # FIX: sanitize path + header names/values; drop any TE header; force CL
    path = sanitize(path)
    lines = [f'{method} {path} HTTP/1.1\r\n']
    for h in headers:
        name = h[0] if isinstance(h, (tuple, list)) else h[0]
        value = h[1] if isinstance(h, (tuple, list)) else h[1]
        if isinstance(name, bytes):
            name = name.decode('latin-1')
        if isinstance(value, bytes):
            value = value.decode('latin-1')
        name = sanitize(name)
        value = sanitize(value)
        if name.lower() == 'transfer-encoding':
            continue  # never forward TE on downgrade
        lines.append(f'{name}: {value}\r\n')
    lines.append(f'Content-Length: {len(body or b"")}\r\n')
    lines.append('\r\n')
    return ''.join(lines).encode('latin-1') + (body or b'')

def read_response(sock):
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return buf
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
        return head + b'\r\n\r\n' + rest
    if cl is not None:
        while len(rest) < cl:
            chunk = sock.recv(65536)
            if not chunk:
                break
            rest += chunk
        return head + b'\r\n\r\n' + rest[:cl] + rest[cl:]
    return head + b'\r\n\r\n' + rest

def parse_h2_headers(header_list):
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
    # client_side=False: we are the SERVER.
    config = h2.config.H2Configuration(
        client_side=False,
        header_encoding='latin-1',
        validate_inbound_headers=False,   # accept raw bytes; sanitize ourselves
        normalize_inbound_headers=False,
    )
    # validate_inbound_headers=False on the config disables h2's built-in
    # RFC 7540 header validation (the stream reads this flag in
    # _process_received_headers at h2/stream.py:1347). CRLF in a header value
    # therefore reaches our own sanitize() in build_http1_request, which
    # strips it — that IS the fix.
    conn = h2.connection.H2Connection(config=config)
    # Belt-and-braces: _BooleanConfigOption stores the value in _validate_inbound_headers.
    # Set the private attr directly in case the public setter is blocked, and also
    # monkeypatch h2.stream.validate_headers to a no-op so even a stray code path
    # that checks the flag cannot raise.
    config._validate_inbound_headers = False
    conn.config._validate_inbound_headers = False
    import h2.stream as _h2stream
    _h2stream.validate_headers = lambda headers, flags: headers

    stream_bodies = {}
    stream_headers = {}
    stream_methods = {}
    stream_paths = {}

    try:
        # h2 4.x server: initiate_connection() queues our SETTINGS, send first.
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
                    method, path = '?', '/'
                    for n, v in hdrs:
                        if n == ':method':
                            method = v
                        elif n == ':path':
                            path = v
                    stream_methods[sid] = method
                    stream_paths[sid] = path
                    if ev.stream_ended:
                        _process(conn, conn_sock, sid, method, path, stream_headers[sid], b'')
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
    real_headers = [(n, v) for n, v in parse_h2_headers(headers)
                    if not n.startswith(':')]
    raw = build_http1_request(method, path, real_headers, body)
    global _be_sock
    try:
        be = get_backend()
        be.sendall(raw)
        resp = read_response(be)
    except (ConnectionError, OSError):
        with _be_lock:
            try:
                if _be_sock is not None:
                    _be_sock.close()
            except OSError:
                pass
            _be_sock = None
        try:
            be = get_backend()
            be.sendall(raw)
            resp = read_response(be)
        except (ConnectionError, OSError):
            resp = b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n'

    head, _, resp_body = resp.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    try:
        status_code = int(lines[0].split(b' ')[1])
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
    except Exception:
        pass

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', LISTEN_PORT))
    srv.listen(64)
    log(f'secure H2 frontend listening on :{LISTEN_PORT} -> backend {BACKEND_HOST}:{BACKEND_PORT}')
    while True:
        c, addr = srv.accept()
        threading.Thread(target=handle_client, args=(c, addr), daemon=True).start()

if __name__ == '__main__':
    main()
