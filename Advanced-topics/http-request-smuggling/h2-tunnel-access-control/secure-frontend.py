#!/usr/bin/env python3
"""
SECURE front-end proxy for: "Bypassing access controls via HTTP/2 request tunnelling"

Same as frontend.py but with the FIX applied:
  - Sanitizes header NAMES: strips/rejects any CR (\\r) or LF (\\n) characters
    This prevents CRLF injection via header names, which is the root cause
    of the request tunnelling vulnerability.
  - Also validates :path pseudo-header for CRLF
"""

import socket
import threading
import sys
import os
import re

BACKEND_HOST = os.environ.get('BACKEND_HOST', '127.0.0.1')
BACKEND_PORT = int(os.environ.get('BACKEND_PORT', '5411'))
LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '5411'))  # placeholder, overridden by env
FRONTEND_KEY = os.environ.get('FRONTEND_KEY', 'lab-frontend-key-12345')

CLIENT_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

# SECURITY FIX: sanitize header names and :path — reject CRLF
CRLF_PATTERN = re.compile(r'[\r\n]')

def sanitize_header_name(name):
    """SECURITY FIX: remove CR/LF from header names to prevent CRLF injection."""
    return CRLF_PATTERN.sub('', name)

def sanitize_path(path):
    """SECURITY FIX: remove CR/LF from :path to prevent request line injection."""
    return CRLF_PATTERN.sub('', path)

def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('connection closed')
        buf += chunk
    return buf

def read_frame(sock):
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
        return []

def build_http1_request(headers, body, frontend_key):
    lines = []
    method = 'GET'
    path = '/'
    host = 'localhost'
    for name, value in headers:
        lname = name.lower()
        if lname == ':method':
            method = value
        elif lname == ':path':
            # SECURITY FIX: sanitize path
            path = sanitize_path(value)
        elif lname == ':scheme':
            continue
        elif lname == ':authority':
            host = value
        else:
            # SECURITY FIX: sanitize header name — strip CR/LF
            safe_name = sanitize_header_name(name)
            lines.append(f'{safe_name}: {value}')

    auth_headers = (
        f'X-SSL-VERIFIED: 0\r\n'
        f'X-SSL-CLIENT-CN: null\r\n'
        f'X-FRONTEND-KEY: {frontend_key}\r\n'
    )

    request_line = f'{method} {path} HTTP/1.1\r\n'
    host_line = f'Host: {host}\r\n'
    all_headers = '\r\n'.join(lines)
    if all_headers:
        all_headers += '\r\n'
    cl = f'Content-Length: {len(body)}\r\n' if body else ''
    raw = request_line + host_line + all_headers + cl + auth_headers + 'Connection: close\r\n\r\n'
    return raw.encode('latin-1') + body

def handle_client(conn, addr):
    try:
        preface = recv_exact(conn, len(CLIENT_PREFACE))
        if preface != CLIENT_PREFACE:
            conn.close()
            return

        h2conn = H2Connection()
        conn.sendall(encode_frame(0x4, 0, 0, b''))

        headers = []
        body = b''
        stream_id = 1

        while True:
            try:
                ftype, flags, sid, payload = read_frame(conn)
            except (ConnectionError, socket.timeout):
                break

            if ftype == 0x4 and not (flags & 0x1):
                conn.sendall(encode_frame(0x4, 0x1, 0, b''))
                continue

            if ftype == 0x1:
                stream_id = sid
                offset = 0
                if flags & 0x8:
                    pad_len = payload[0]
                    payload = payload[1:len(payload)-pad_len] if pad_len else payload[1:]
                if flags & 0x20:
                    payload = payload[5:]
                header_block = payload[offset:] if offset else payload
                headers = h2conn.decode_headers(header_block)
                if flags & 0x1:
                    break

            elif ftype == 0x0:
                if flags & 0x8:
                    pad_len = payload[0]
                    payload = payload[1:len(payload)-pad_len] if pad_len else payload[1:]
                body += payload
                if flags & 0x1:
                    break

            elif ftype == 0x8:
                continue
            elif ftype == 0x6:
                if not (flags & 0x1):
                    conn.sendall(encode_frame(0x6, 0x1, 0, payload))
                continue
            elif ftype == 0x7:
                break

        http1_raw = build_http1_request(headers, body, FRONTEND_KEY)
        be = socket.create_connection((BACKEND_HOST, BACKEND_PORT), timeout=10)
        be.sendall(http1_raw)

        be_response = b''
        be.settimeout(10)
        try:
            while True:
                chunk = be.recv(65536)
                if not chunk:
                    break
                be_response += chunk
        except socket.timeout:
            pass
        be.close()

        resp_head, _, resp_body = be_response.partition(b'\r\n\r\n')
        resp_lines = resp_head.decode('latin-1', errors='replace').split('\r\n')
        status_line = resp_lines[0] if resp_lines else 'HTTP/1.1 502 Bad Gateway'
        parts = status_line.split(' ', 2)
        status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 502

        try:
            import hpack
            enc = hpack.Encoder()
            resp_headers = [(line.split(':', 1)[0].strip(), line.split(':', 1)[1].strip()) for line in resp_lines[1:] if ':' in line]
            header_block = enc.encode([(':status', str(status_code))] + resp_headers)
        except ImportError:
            header_block = b''
            for line in resp_lines[1:]:
                if ':' in line:
                    k, v = line.split(':', 1)
                    header_block += b'\x00' + bytes([len(k.strip())]) + k.strip().encode() + bytes([len(v.strip())]) + v.strip().encode()
            header_block = b'\x00' + bytes([7]) + b':status' + bytes([len(str(status_code))]) + str(status_code).encode() + header_block

        conn.sendall(encode_frame(0x1, 0x4, stream_id, header_block))
        if resp_body:
            for i in range(0, len(resp_body), 16384):
                chunk = resp_body[i:i+16384]
                is_last = (i + 16384 >= len(resp_body))
                conn.sendall(encode_frame(0x0, 0x1 if is_last else 0x0, stream_id, chunk))
        else:
            conn.sendall(encode_frame(0x0, 0x1, stream_id, b''))
        conn.sendall(encode_frame(0x7, 0, 0, b'\x00\x00\x00\x00\x00\x00\x00\x00'))

    except Exception as e:
        print(f'[secure-frontend] Error: {e}', file=sys.stderr)
    finally:
        try:
            conn.close()
        except Exception:
            pass

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('0.0.0.0', LISTEN_PORT))
    sock.listen(50)
    print(f'[secure-frontend] HTTP/2 front-end (SECURE) listening on port {LISTEN_PORT}', flush=True)
    while True:
        conn, addr = sock.accept()
        conn.settimeout(30)
        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()

if __name__ == '__main__':
    main()
