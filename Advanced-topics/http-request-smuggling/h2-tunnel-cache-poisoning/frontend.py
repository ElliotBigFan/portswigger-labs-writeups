#!/usr/bin/env python3
"""
Vulnerable HTTP/2 front-end with web cache for the H2 request-tunnelling
cache-poisoning lab.

Architecture:
  client --HTTP/2--> [frontend.py] --HTTP/1.1--> [backend.py]

The front-end:
  1. Terminates HTTP/2 (h2 library, prior-knowledge, no TLS).
  2. Caches GET responses for paths NOT starting with /resources (key = path+query).
     Cache TTL = 30 seconds. Cache-Control: max-age=30 on cacheable responses.
  3. Downgrades each request to HTTP/1.1 on a FRESH back-end connection per request
     (so classic smuggling does not work — only tunnelling via :path injection).
  4. Appends auth headers to every downgraded request.

VULNERABILITY: build_http1_request() uses the :path pseudo-header VERBATIM in the
HTTP/1.1 request line. If :path contains \r\n, the attacker can inject headers or
a whole second request (request tunnelling). The tunnelled response gets written
back to the client AND cached under the original cache key.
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

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '6200'))
BACKEND_HOST = os.environ.get('BACKEND_HOST', '127.0.0.1')
BACKEND_PORT = int(os.environ.get('BACKEND_PORT', '6210'))
FRONTEND_KEY = os.environ.get('FRONTEND_KEY', 'lab-frontend-key-12345')

CACHE = {}  # key -> (timestamp, status_line, headers_list, body_bytes)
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


def build_http1_request(method, path, headers):
    """Build the downgraded HTTP/1.1 request. VULNERABLE: :path is used verbatim
    in the request line, and header names are used verbatim (CRLF not stripped)."""
    lines = [f'{method} {path} HTTP/1.1\r\n']
    for h in headers:
        name, value = h[0], h[1]
        # Skip HTTP/2 pseudo-headers (they are handled separately)
        if name.startswith(b':'):
            continue
        name_s = name.decode('latin-1') if isinstance(name, bytes) else name
        value_s = value.decode('latin-1') if isinstance(value, bytes) else value
        lines.append(f'{name_s}: {value_s}\r\n')
    lines.append(f'X-SSL-VERIFIED: 0\r\n')
    lines.append(f'X-SSL-CLIENT-CN: null\r\n')
    lines.append(f'X-FRONTEND-KEY: {FRONTEND_KEY}\r\n')
    lines.append('\r\n')
    return ''.join(lines).encode('latin-1')


def handle_client(conn_sock, addr):
    """Handle one HTTP/2 client connection."""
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
            print(f'[frontend] h2 error: {type(e).__name__}: {e}', file=sys.stderr)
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
                method = None
                path = None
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
                if not method:
                    method = 'GET'
                if not path:
                    path = '/'
                if authority and not any(
                    (h[0].decode('latin-1') if isinstance(h[0], bytes) else h[0]).lower() == 'host'
                    for h in hdrs
                ):
                    hdrs.insert(0, (b'host', authority.encode('latin-1')))

                # Cache key = the outer path only (strip CRLF-injected tunnel suffix).
                # The cache key includes the query string, so '/?cb=measure' and '/'
                # are DIFFERENT cache entries — this lets the test evict '/' by
                # requesting a different query while the poison still lands on '/'.
                outer_path = path.split(' ')[0].split('\r')[0].split('\n')[0]
                is_tunnel = '\r' in path or '\n' in path
                cache_key = None
                if method.upper() in ('GET', 'HEAD') and not outer_path.startswith('/resources'):
                    cache_key = outer_path
                    # A tunnelled request (CRLF in :path) must NEVER be served
                    # from cache — but its RESPONSE should still poison the cache
                    # under the outer path. So only the cache HIT check is skipped.
                    if not is_tunnel:
                        cached = cache_get(cache_key)
                        if cached is not None:
                            print(f'[frontend] CACHE HIT key={cache_key!r} body_len={len(cached[3])} xss={b"<script>" in cached[3]}', file=sys.stderr, flush=True)
                            _, status_code, resp_headers, resp_body = cached
                            try:
                                resp_h2 = [(b':status', str(status_code).encode())]
                                for k, v in resp_headers:
                                    ks = k.encode('latin-1') if isinstance(k, str) else k
                                    vs = v.encode('latin-1') if isinstance(v, str) else v
                                    resp_h2.append((ks, vs))
                                resp_h2.append((b'cache-control', b'max-age=30'))
                                resp_h2.append((b'x-cache', b'HIT'))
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
                    else:
                        # Tunnelled request: skip cache HIT, go to backend.
                        # The response will still be cached under cache_key below.
                        pass

                # Build downgraded HTTP/1.1 request to back-end (FRESH connection per request)
                raw = build_http1_request(method, path, hdrs)
                print(f'[frontend] REQ method={method!r} path={path[:80]!r} cache_key={cache_key!r} is_tunnel={is_tunnel!r}', file=sys.stderr, flush=True)

                # Send body if present (for POST)
                body_data = b''
                # Collect DATA frames
                # (handled below in DataReceived)

                DBG = os.environ.get('FE_DEBUG', '')
                try:
                    if DBG:
                        with open(DBG, 'a') as f:
                            f.write(f'connecting to {BACKEND_HOST}:{BACKEND_PORT}\n')
                    be = socket.create_connection((BACKEND_HOST, BACKEND_PORT), timeout=10)
                    be.settimeout(10)
                    if DBG:
                        with open(DBG, 'a') as f:
                            f.write(f'connected, sending {len(raw)} bytes: {raw[:120]!r}\n')
                    be.sendall(raw)
                    if body_data:
                        be.sendall(body_data)
                    be_conn = BufConn(be)

                    # Read response head
                    if DBG:
                        with open(DBG, 'a') as f:
                            f.write('reading head...\n')
                    status_code, resp_headers, raw_head = be_conn.read_head()
                    if DBG:
                        with open(DBG, 'a') as f:
                            f.write(f'read_head: code={status_code} raw_len={len(raw_head)} headers={len(resp_headers)}\n')
                    if not raw_head:
                        be.close()
                        continue

                    # Read body. For HEAD outer requests, the response has no body BUT
                    # if the :path carried a tunnelled request, the backend will send
                    # a SECOND response after the HEAD response head. We must NOT
                    # pass is_head=True here — instead read 0 bytes for HEAD, then
                    # the extra-read loop below picks up the tunnelled response.
                    # Actually: HEAD responses have no body per spec, but our backend
                    # (http.server) for HEAD / sends headers with Content-Length: 165
                    # and NO body. If we call read_body with is_head=False, it will
                    # try to read 165 bytes — but those bytes are actually the START
                    # of the tunnelled second response! That's exactly the poison.
                    if method.upper() == 'HEAD':
                        body = b''  # HEAD response has no body; tunnelled data comes via `extra`
                    else:
                        body = be_conn.read_body(resp_headers, is_head=False)
                    if DBG:
                        with open(DBG, 'a') as f:
                            f.write(f'body read: len={len(body)} has_xss={b"<script>" in body}\n')
                            f.flush()

                    # VULNERABILITY: if the downgraded request tunneled a second request,
                    # there may be extra bytes after the first response's body.
                    # The front-end reads ALL remaining data from the backend connection
                    # and appends it to the body — this is how the tunnelled response
                    # leaks into (and poisons) the cached entry.
                    extra = b''
                    try:
                        be.settimeout(2)
                        extra = be_conn.buf  # drain any buffered bytes first
                        be_conn.buf = b''
                        while True:
                            chunk = be.recv(65536)
                            if not chunk:
                                break
                            extra += chunk
                            # Stop once we have a complete HTTP response in extra
                            if b'\r\n\r\n' in extra:
                                # check if it has content-length and full body
                                hdr_end = extra.index(b'\r\n\r\n') + 4
                                head_part = extra[:hdr_end].decode('latin-1', 'replace').lower()
                                cl = 0
                                for ln in head_part.split('\r\n'):
                                    if ln.startswith('content-length:'):
                                        cl = int(ln.split(':')[1].strip())
                                if cl and len(extra) >= hdr_end + cl:
                                    break
                                if not cl and b'HTTP/1.1' in extra[:20]:
                                    # no CL — assume complete when we see \r\n\r\n
                                    break
                    except (socket.timeout, ConnectionError, OSError):
                        pass
                    finally:
                        try:
                            be.close()
                        except Exception:
                            pass
                    if extra:
                        body = body + extra
                        print(f'[frontend] TUNNELLED {len(extra)} extra (cache_key={cache_key!r} method={method!r})', file=sys.stderr, flush=True)

                    # Cache the response (including tunnelled poison — that's the vuln)
                    # A HEAD outer request with tunnelled data has the poison in `body`
                    # (the extra bytes). Cache it under the outer path so the next
                    # GET / serves the poisoned content.
                    print(f'[frontend] BEFORE-CACHE cache_key={cache_key!r} status={status_code!r} body_len={len(body)} xss={b"<script>" in body}', file=sys.stderr, flush=True)
                    if cache_key and status_code == 200:
                        cache_put(cache_key, status_code, resp_headers, body)
                        print(f'[frontend] CACHED key={cache_key!r}', file=sys.stderr, flush=True)

                    # Add cache headers to response
                    resp_h2 = [(b':status', str(status_code).encode())]
                    for k, v in resp_headers:
                        ks = k.encode('latin-1') if isinstance(k, str) else k
                        vs = v.encode('latin-1') if isinstance(v, str) else v
                        resp_h2.append((ks, vs))
                    if cache_key:
                        resp_h2.append((b'cache-control', b'max-age=30'))
                        resp_h2.append((b'x-cache', b'MISS'))

                    conn.send_headers(stream_id, resp_h2)
                    # Send body in chunks (max frame size 16384)
                    offset = 0
                    while offset < len(body):
                        chunk = body[offset:offset + 16384]
                        end = (offset + 16384 >= len(body))
                        conn.send_data(stream_id, chunk, end_stream=end)
                        offset += 16384
                    if len(body) == 0:
                        conn.send_data(stream_id, b'', end_stream=True)
                    conn_sock.sendall(conn.data_to_send())

                except Exception as e:
                    tb = sys.exc_info()[2]
                    lineno = tb.tb_lineno if tb else '?'
                    fname = tb.tb_frame.f_code.co_filename.split('/')[-1] if tb else '?'
                    msg = f'backend error: {type(e).__name__}: {e} at {fname}:{lineno}\n'
                    if DBG:
                        with open(DBG, 'a') as f:
                            f.write(msg)
                            import traceback
                            traceback.print_exc(file=f)
                    else:
                        print(msg.strip(), file=sys.stderr)
                    try:
                        conn.send_headers(stream_id, [(b':status', b'502')])
                        conn.send_data(stream_id, f'Bad Gateway: {e}'.encode(), end_stream=True)
                        conn_sock.sendall(conn.data_to_send())
                    except Exception:
                        pass

            elif isinstance(event, h2.events.DataReceived):
                # Forward DATA to backend — simplified: buffer and send after headers
                # For this lab, the tunnelled request is entirely in :path, so DATA is empty
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)

            elif isinstance(event, h2.events.StreamEnded):
                pass

            elif isinstance(event, h2.events.StreamReset):
                pass

            elif isinstance(event, h2.events.ConnectionTerminated):
                break


if __name__ == '__main__':
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', LISTEN_PORT))
    srv.listen(50)
    print(f'[frontend] HTTP/2 front-end (with cache) listening on port {LISTEN_PORT}, back-end at {BACKEND_HOST}:{BACKEND_PORT}', file=sys.stderr)
    print(f'[frontend] X-FRONTEND-KEY: {FRONTEND_KEY}', file=sys.stderr)
    while True:
        cs, addr = srv.accept()
        t = threading.Thread(target=handle_client, args=(cs, addr), daemon=True)
        t.start()
