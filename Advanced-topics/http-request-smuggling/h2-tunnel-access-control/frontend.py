#!/usr/bin/env python3
"""
Front-end proxy for: "Bypassing access controls via HTTP/2 request tunnelling" (EXPERT)

Simulates a front-end load balancer that:
  - Accepts HTTP/2 from clients (h2c, no TLS)
  - Downgrades to HTTP/1.1 when forwarding to the back-end
  - Appends client-authentication headers (X-SSL-VERIFIED, X-SSL-CLIENT-CN, X-FRONTEND-KEY)
  - VULNERABILITY: does NOT sanitize header NAMES for CRLF (\\r\\n).
    A header name containing "foo: bar\\r\\nHost: evil" causes the downgraded
    HTTP/1.1 request to contain an injected Host header (or any other header/request).

The front-end opens a NEW connection to the back-end for EVERY request
(no connection reuse), so classic request smuggling (desync) does NOT work.
But request TUNNELLING works: the injected CRLF in a header name lets us
embed a full second HTTP/1.1 request inside the first one. The back-end
parses both, and the second response gets tunnelled back inside the first.

Back-end auth model: trusts X-SSL-VERIFIED, X-SSL-CLIENT-CN, X-FRONTEND-KEY
headers (normally set by a TLS-terminating proxy). Admin panel at /admin
requires X-SSL-VERIFIED: 1 + X-SSL-CLIENT-CN: administrator + valid X-FRONTEND-KEY.
"""

import socket
import threading
import uuid
import sys
import os

BACKEND_HOST = os.environ.get('BACKEND_HOST', '127.0.0.1')
BACKEND_PORT = int(os.environ.get('BACKEND_PORT', '5411'))
LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '5410'))
FRONTEND_KEY = os.environ.get('FRONTEND_KEY', 'lab-frontend-key-12345')

# Minimal HTTP/2 frame parser (h2c prior-knowledge, no TLS)
# We only need: HEADERS frames (type 0x1) with END_HEADERS flag, and DATA frames (type 0x0)
# We parse the client preface, SETTINGS, then HEADERS.

CLIENT_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('connection closed')
        buf += chunk
    return buf

def read_frame(sock):
    """Read one HTTP/2 frame. Returns (type, flags, stream_id, payload)."""
    header = recv_exact(sock, 9)
    length = int.from_bytes(header[0:3], 'big')
    ftype = header[3]
    flags = header[4]
    stream_id = int.from_bytes(header[5:9], 'big') & 0x7FFFFFFF
    payload = recv_exact(sock, length) if length > 0 else b''
    return ftype, flags, stream_id, payload

def encode_frame(ftype, flags, stream_id, payload):
    length = len(payload)
    header = length.to_bytes(3, 'big') + bytes([ftype, flags]) + (stream_id & 0x7FFFFFFF).to_bytes(4, 'big')
    return header + payload

def parse_hpack_headers(payload):
    """
    Minimal HPACK decoder — handles literal header field (with/without indexing),
    indexed header field, and dynamic table size update. Enough for our test client
    which sends literal headers. We use hpack library if available, else fallback.
    """
    try:
        import hpack
        dec = hpack.Decoder()
        # We need a persistent decoder per connection; for simplicity, recreate per HEADERS
        # This works if we don't use dynamic table indexing across frames.
        # Actually hpack.Decoder maintains state, so we should keep one per connection.
        # For our test client (Python h2 library), it may use dynamic table. Let's handle it properly.
        return dec.decode(payload)
    except ImportError:
        pass
    # Fallback: very naive HPACK parser (only literal without indexing, no huffman)
    headers = []
    i = 0
    while i < len(payload):
        b = payload[i]
        if b & 0x80:  # indexed
            idx = b & 0x7F
            if idx == 0:
                i += 1
                # 0x80 means index 0 which is invalid, but some impls... skip
                continue
            i += 1
            # We can't resolve static table here easily, but our client should send literals
            headers.append((f':idx-{idx}', ''))
        elif b & 0x40:  # literal with incremental indexing
            i += 1
            name, i = _read_hpack_string(payload, i)
            value, i = _read_hpack_string(payload, i)
            headers.append((name, value))
        elif b & 0x20:  # dynamic table size update
            i += 1
        else:  # literal without indexing / never indexed
            i += 1
            name, i = _read_hpack_string(payload, i)
            value, i = _read_hpack_string(payload, i)
            headers.append((name, value))
    return headers

def _read_hpack_string(data, i):
    """Read an HPACK string (length-prefixed, possibly Huffman)."""
    if i >= len(data):
        return '', i
    huffman = bool(data[i] & 0x80)
    length = data[i] & 0x7F
    i += 1
    if length == 0x7F:  # multi-byte length
        shift = 0
        while True:
            b = data[i]
            i += 1
            length += (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                break
    raw = data[i:i+length]
    i += length
    if huffman:
        try:
            import hpack.huffman
            return hpack.huffman.huffman_decode(raw), i
        except Exception:
            return raw.decode('latin-1'), i
    return raw.decode('latin-1'), i

# Better: use hpack.Decoder persistent per connection
class H2Connection:
    def __init__(self):
        self.hpack_dec = None
        try:
            import hpack
            self.hpack_dec = hpack.Decoder()
        except ImportError:
            self.hpack_dec = None

    def decode_headers(self, payload):
        if self.hpack_dec is not None:
            return self.hpack_dec.decode(payload)
        return parse_hpack_headers(payload)

def build_http1_request(headers, body, frontend_key):
    """
    Convert HTTP/2 headers to an HTTP/1.1 request string for the back-end.
    VULNERABILITY: header names are NOT sanitized for CRLF.
    The front-end appends auth headers AFTER the client headers.
    """
    lines = []
    method = 'GET'
    path = '/'
    for h in headers:
        name, value = h[0], h[1]  # works for both tuple and HeaderTuple
        lname = name.lower()
        if lname == ':method':
            method = value
        elif lname == ':path':
            path = value
        elif lname == ':scheme':
            continue
        elif lname == ':authority':
            # Will be replaced by Host header below
            continue
        else:
            # VULNERABILITY: name is used verbatim — CRLF in name injects new lines.
            # h2 lowercases names, but HTTP/1.1 is case-insensitive so \r\n survives.
            # The value is appended after ': ' — design payloads so the trailing
            # ': value' lands in the body or a harmless header.
            lines.append(f'{name}: {value}')

    # Add Host header from :authority (or default)
    host = 'localhost'
    for h in headers:
        if h[0].lower() == ':authority':
            host = h[1]
            break

    # Front-end appends client auth headers
    auth_headers = (
        f'X-SSL-VERIFIED: 0\r\n'
        f'X-SSL-CLIENT-CN: null\r\n'
        f'X-FRONTEND-KEY: {frontend_key}\r\n'
    )

    request_line = f'{method} {path} HTTP/1.1\r\n'
    host_line = f'Host: {host}\r\n'
    # VULNERABILITY: header names used verbatim — CRLF in name injects arbitrary
    # lines into the downgraded HTTP/1.1 request. The ': value' suffix from the
    # original header is appended to the last injected line.
    all_headers = ''.join(f'{h}\r\n' for h in lines)

    # Content-Length from body
    cl = f'Content-Length: {len(body)}\r\n' if body else ''

    raw = request_line + host_line + all_headers + cl + auth_headers + 'Connection: close\r\n\r\n'
    return raw.encode('latin-1') + body

def handle_client(conn, addr):
    try:
        # Read client preface
        preface = recv_exact(conn, len(CLIENT_PREFACE))
        if preface != CLIENT_PREFACE:
            conn.close()
            return

        h2conn = H2Connection()

        # Send our SETTINGS frame
        conn.sendall(encode_frame(0x4, 0, 0, b''))

        # Read and handle frames until we get a HEADERS frame
        headers = []
        body = b''
        stream_id = 1

        while True:
            try:
                ftype, flags, sid, payload = read_frame(conn)
            except (ConnectionError, socket.timeout):
                break

            # Send SETTINGS ACK if we got SETTINGS
            if ftype == 0x4 and not (flags & 0x1):  # SETTINGS without ACK
                conn.sendall(encode_frame(0x4, 0x1, 0, b''))
                continue

            if ftype == 0x1:  # HEADERS
                stream_id = sid
                # Parse header block fragment
                # Handle padding and priority flags
                offset = 0
                if flags & 0x8:  # PADDED
                    pad_len = payload[0]
                    offset = 1
                    payload = payload[1:len(payload)-pad_len] if pad_len else payload[1:]
                if flags & 0x20:  # PRIORITY
                    offset += 5
                    payload = payload[5:]
                header_block = payload[offset:] if offset else payload
                headers = h2conn.decode_headers(header_block)

                if flags & 0x4:  # END_HEADERS
                    pass  # we got all headers

                # If END_STREAM, no body
                end_stream = bool(flags & 0x1)
                if end_stream:
                    break
                # else continue to read DATA frames

            elif ftype == 0x0:  # DATA
                offset = 0
                if flags & 0x8:  # PADDED
                    pad_len = payload[0]
                    payload = payload[1:len(payload)-pad_len] if pad_len else payload[1:]
                body += payload
                if flags & 0x1:  # END_STREAM
                    break

            elif ftype == 0x8:  # WINDOW_UPDATE
                continue
            elif ftype == 0x6:  # PING
                if not (flags & 0x1):
                    conn.sendall(encode_frame(0x6, 0x1, 0, payload))
                continue
            elif ftype == 0x7:  # GOAWAY
                break
            else:
                continue

        # Build HTTP/1.1 request for back-end (VULNERABILITY: no CRLF sanitization on header names)
        http1_raw = build_http1_request(headers, body, FRONTEND_KEY)

        # Forward to back-end. HTTP/1.1 keep-alive means the socket stays open,
        # so a smuggled second request inside the body gets parsed -> TUNNELLING.
        be = socket.create_connection((BACKEND_HOST, BACKEND_PORT), timeout=10)
        be.sendall(http1_raw)

        # Read ALL back-end data (may contain multiple responses if tunnelled)
        be_response = b''
        be.settimeout(5)
        try:
            while True:
                chunk = be.recv(65536)
                if not chunk:
                    break
                be_response += chunk
        except socket.timeout:
            pass
        except (ConnectionError, OSError):
            pass
        be.close()

        # Parse into individual HTTP/1.1 responses
        responses = []
        rest = be_response
        while rest:
            head, sep, body_part = rest.partition(b'\r\n\r\n')
            if not sep:
                break
            rlines = head.decode('latin-1', errors='replace').split('\r\n')
            status_line = rlines[0] if rlines else 'HTTP/1.1 502 Bad Gateway'
            cl = 0
            resp_hdrs = []
            for line in rlines[1:]:
                if ':' in line:
                    k, v = line.split(':', 1)
                    k = k.strip(); v = v.strip()
                    resp_hdrs.append((k, v))
                    if k.lower() == 'content-length':
                        try: cl = int(v)
                        except: cl = 0
            body_bytes = body_part[:cl]
            rest = body_part[cl:]
            responses.append((status_line, resp_hdrs, body_bytes))

        if not responses:
            responses = [('HTTP/1.1 502 Bad Gateway', [], b'<h1>502</h1>')]

        # Log tunnelled extra responses
        if len(responses) > 1:
            for i, (sl, hdrs, bd) in enumerate(responses[1:], 1):
                sys.stderr.write('TUNNELLED[' + str(i) + '] ' + sl + ' body=' + repr(bd[:500]) + chr(10))
                sys.stderr.flush()

        # Send the FIRST response back to the HTTP/2 client
        status_line, resp_hdrs, body_bytes = responses[0]
        parts = status_line.split(' ', 2)
        status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 502

        try:
            import hpack
            enc = hpack.Encoder()
            h2_headers = [(':status', str(status_code))] + [(k.lower(), v) for k, v in resp_hdrs]
            header_block = enc.encode(h2_headers)
        except Exception:
            h2_headers = [(':status', str(status_code))] + [(k.lower(), v) for k, v in resp_hdrs]
            header_block = _naive_hpack_encode(h2_headers)

        # Wrap all sends in try/except — client may disconnect at any time
        try:
            conn.sendall(encode_frame(0x1, 0x4, stream_id, header_block))
        except (ConnectionError, OSError):
            return  # client gone, nothing more to do

        try:
            if body_bytes:
                for i in range(0, len(body_bytes), 16384):
                    chunk = body_bytes[i:i+16384]
                    is_last = (i + 16384 >= len(body_bytes))
                    flags = 0x1 if is_last else 0x0
                    conn.sendall(encode_frame(0x0, flags, stream_id, chunk))
            else:
                conn.sendall(encode_frame(0x0, 0x1, stream_id, b''))
        except (ConnectionError, OSError):
            return

        try:
            conn.sendall(encode_frame(0x7, 0, 0, (0).to_bytes(4, 'big') + (0).to_bytes(4, 'big')))
        except (ConnectionError, OSError):
            pass

    except Exception as e:
        import traceback
        print(f'[frontend] Error handling {addr}: {e}', file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
    finally:
        try:
            conn.close()
        except Exception:
            pass

def _naive_hpack_encode(headers):
    """Very naive HPACK encoder: literal header field without indexing, no Huffman."""
    out = b''
    for name, value in headers:
        name_b = name.encode('latin-1')
        value_b = value.encode('latin-1')
        out += b'\x00'  # literal without indexing, new name
        out += _hpack_string(name_b)
        out += _hpack_string(value_b)
    return out

def _hpack_string(data):
    """Encode a string with length prefix (no Huffman)."""
    length = len(data)
    if length < 127:
        return bytes([length]) + data
    else:
        return bytes([127]) + (length - 127).to_bytes(2, 'big') + data

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('0.0.0.0', LISTEN_PORT))
    sock.listen(50)
    print(f'[frontend] HTTP/2 front-end listening on port {LISTEN_PORT}, back-end at {BACKEND_HOST}:{BACKEND_PORT}', flush=True)
    print(f'[frontend] X-FRONTEND-KEY: {FRONTEND_KEY}', flush=True)

    while True:
        conn, addr = sock.accept()
        conn.settimeout(30)
        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()

if __name__ == '__main__':
    main()
