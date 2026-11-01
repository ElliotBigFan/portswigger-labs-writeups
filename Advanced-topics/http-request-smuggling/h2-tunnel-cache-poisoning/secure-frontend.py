#!/usr/bin/env python3
"""
SECURE HTTP/2 front-end with web cache — strips \r and \n from :path and header
names before downgrading, preventing request tunnelling.

Same architecture as frontend.py but sanitizes all header names and :path.
"""
import sys
import os
import socket
import time
import threading
import h2.connection
import h2.config
import h2.events

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from http_io import BufConn, read_head, read_body, parse_head

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '6201'))
BACKEND_HOST = os.environ.get('BACKEND_HOST', '127.0.0.1')
BACKEND_PORT = int(os.environ.get('BACKEND_PORT', '6211'))
FRONTEND_KEY = os.environ.get('FRONTEND_KEY', 'lab-frontend-key-12345')

CACHE = {}
CACHE_TTL = 30
CACHE_LOCK = threading.Lock()


def cache_get(key):
    with CACHE_LOCK:
        entry = CACHE.get(key)
        if entry and time.time() - entry[0] < CACHE_TTL:
            return entry
        if entry:
            del CACHE[key]
    return None


def cache_put(key, status_line, headers_list, body):
    with CACHE_LOCK:
        CACHE[key] = (time.time(), status_line, headers_list, body)


def sanitize(s):
    """Strip CR and LF — the fix for request tunnelling."""
    return s.replace('\r', '').replace('\n', '')


def build_http1_request(method, path, headers):
    lines = [f'{method} {sanitize(path)} HTTP/1.1\r\n']
    for h in headers:
        name, value = h[0], h[1]
        if name.startswith(b':'):
            continue
        name_s = sanitize(name.decode('latin-1') if isinstance(name, bytes) else name)
        value_s = value.decode('latin-1') if isinstance(value, bytes) else value
        lines.append(f'{name_s}: {value_s}\r\n')
    lines.append(f'X-SSL-VERIFIED: 0\r\n')
    lines.append(f'X-SSL-CLIENT-CN: null\r\n')
    lines.append(f'X-FRONTEND-KEY: {FRONTEND_KEY}\r\n')
    lines.append('Connection: close\r\n')
    lines.append('\r\n')
    return ''.join(lines).encode('latin-1')


def handle_client(conn_sock, addr):
    config = h2.config.H2Configuration(client_side=False, validate_inbound_headers=False)
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    try:
        conn_sock.sendall(conn.data_to_send())
    except Exception:
        return

    buf = b''
    while True:
        try:
            data = conn_sock.recv(65536)
        except Exception:
            break
        if not data:
            break
        buf += data
        try:
            events = conn.receive_data(buf)
            buf = b''
        except Exception as e:
            print(f'[secure-fe] h2 error: {e}', file=sys.stderr)
            break
        try:
            out = conn.data_to_send()
            if out:
                conn_sock.sendall(out)
        except Exception:
            break

        for event in events:
            if isinstance(event, h2.events.RequestReceived):
                stream_id = event.stream_id
                method = 'GET'
                path = '/'
                authority = None
                hdrs = []
                for h in event.headers:
                    name, value = h[0], h[1]
                    ns = name.decode('latin-1') if isinstance(name, bytes) else name
                    if ns == ':method':
                        method = value.decode('latin-1') if isinstance(value, bytes) else value
                    elif ns == ':path':
                        path = value.decode('latin-1') if isinstance(value, bytes) else value
                    elif ns == ':authority':
                        authority = value.decode('latin-1') if isinstance(value, bytes) else value
                    else:
                        hdrs.append((name, value))
                if authority and not any(
                    (h[0].decode('latin-1') if isinstance(h[0], bytes) else h[0]).lower() == 'host'
                    for h in hdrs
                ):
                    hdrs.insert(0, (b'host', authority.encode('latin-1')))

                cache_key = None
                if method.upper() == 'GET' and not path.startswith('/resources'):
                    cache_key = path
                    cached = cache_get(cache_key)
                    if cached:
                        _, status_code, resp_headers, resp_body = cached
                        resp_h2 = [(b':status', str(status_code).encode())]
                        for k, v in resp_headers:
                            ks = k.encode('latin-1') if isinstance(k, str) else k
                            vs = v.encode('latin-1') if isinstance(v, str) else v
                            resp_h2.append((ks, vs))
                        resp_h2.append((b'cache-control', b'max-age=30'))
                        resp_h2.append((b'x-cache', b'HIT'))
                        try:
                            conn.send_headers(stream_id, resp_h2)
                            offset = 0
                            while offset < len(resp_body):
                                chunk = resp_body[offset:offset + 16384]
                                end = (offset + 16384 >= len(resp_body))
                                conn.send_data(stream_id, chunk, end_stream=end)
                                offset += 16384
                            if len(resp_body) == 0:
                                conn.send_data(stream_id, b'', end_stream=True)
                            conn_sock.sendall(conn.data_to_send())
                        except Exception:
                            pass
                        continue

                raw = build_http1_request(method, path, hdrs)
                try:
                    be = socket.create_connection((BACKEND_HOST, BACKEND_PORT), timeout=10)
                    be.sendall(raw)
                    be_conn = BufConn(be)
                    status_code, resp_headers, raw_head = be_conn.read_head()
                    if not raw_head:
                        be.close()
                        continue
                    body = be_conn.read_body(resp_headers)
                    be.close()

                    if cache_key and status_code == 200:
                        cache_put(cache_key, status_code, resp_headers, body)

                    resp_h2 = [(b':status', str(status_code).encode())]
                    for k, v in resp_headers:
                        ks = k.encode('latin-1') if isinstance(k, str) else k
                        vs = v.encode('latin-1') if isinstance(v, str) else v
                        resp_h2.append((ks, vs))
                    if cache_key:
                        resp_h2.append((b'cache-control', b'max-age=30'))
                        resp_h2.append((b'x-cache', b'MISS'))

                    conn.send_headers(stream_id, resp_h2)
                    offset = 0
                    while offset < len(body):
                        chunk = body[offset:offset + 16384]
                        end = (offset + 16384 >= len(body))
                        conn.send_data(stream_id, chunk, end_stream=end)
                        offset += 16384
                    if len(body) == 0:
                        conn.send_data(stream_id, b'', end_stream=True)
                    conn_sock.sendall(conn.data_to_send())
                    be.close()
                except Exception as e:
                    print(f'[secure-fe] backend error: {e}', file=sys.stderr)
                    try:
                        conn.send_headers(stream_id, [(b':status', b'502')])
                        conn.send_data(stream_id, f'Bad Gateway: {e}'.encode(), end_stream=True)
                        conn_sock.sendall(conn.data_to_send())
                    except Exception:
                        pass

            elif isinstance(event, h2.events.DataReceived):
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.ConnectionTerminated):
                break


if __name__ == '__main__':
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', LISTEN_PORT))
    srv.listen(50)
    print(f'[secure-fe] HTTP/2 secure front-end (with cache) listening on port {LISTEN_PORT}, back-end at {BACKEND_HOST}:{BACKEND_PORT}', file=sys.stderr)
    while True:
        cs, addr = srv.accept()
        t = threading.Thread(target=handle_client, args=(cs, addr), daemon=True)
        t.start()
