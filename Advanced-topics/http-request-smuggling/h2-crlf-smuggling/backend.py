#!/usr/bin/env python3
"""Back-end server for the H2 CRLF smuggling lab.

Plain HTTP/1.1 keep-alive server. Routes:
  GET  /            -> home page with "recent searches" (per-session)
  POST /            -> search, stores query in session's recent-searches list,
                       reflects it on the results page
  GET  /my-account  -> requires session; shows account page
  POST /login       -> sets a session cookie

The back-end uses a SHARED connection from the front-end, so a smuggled
request in the body of a prior request will be parsed as the next request.
"""
import os
import re
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '6410'))

SESSIONS = {}          # sid -> {'searches': [str, ...]}
LOCK = threading.Lock()

def log(*a):
    print('[backend]', *a, file=sys.stderr, flush=True)

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'Backend/1.0'

    # ---- helpers -------------------------------------------------------
    def _sid(self):
        c = self.headers.get('Cookie', '')
        m = re.search(r'session=([^;]+)', c)
        return m.group(1) if m else None

    def _new_sid(self):
        sid = secrets.token_hex(16)
        with LOCK:
            SESSIONS[sid] = {'searches': []}
        return sid

    def _send(self, code, body, ctype='text/html; charset=utf-8', extra=None):
        if isinstance(body, str):
            body = body.encode()
        try:
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            for k, v in (extra or []):
                self.send_header(k, v)
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)
        except (ConnectionError, BrokenPipeError, OSError):
            pass

    def _read_body(self):
        # CL.TE desync: when BOTH Content-Length and Transfer-Encoding: chunked
        # are present, this back-end (like many real servers) prefers TE chunked
        # — reading only up to the terminating 0-chunk and leaving the rest of
        # the body in the socket buffer to be parsed as the NEXT request.
        cl = self.headers.get('Content-Length')
        te = self.headers.get('Transfer-Encoding', '')
        if te and 'chunked' in te.lower():
            data = b''
            while True:
                line = self.rfile.readline().strip()
                if b';' in line:
                    line = line.split(b';')[0]
                try:
                    size = int(line, 16)
                except ValueError:
                    break
                if size == 0:
                    while True:
                        t = self.rfile.readline()
                        if t in (b'\r\n', b'\n', b''):
                            break
                    break
                data += self.rfile.read(size)
                self.rfile.read(2)  # CRLF after chunk
            return data
        if cl:
            try:
                n = int(cl)
            except ValueError:
                return b''
            return self.rfile.read(n) if n > 0 else b''
        return b''

    # ---- routes --------------------------------------------------------
    def do_GET(self):
        path = urlparse(self.path).path
        sid = self._sid()
        if path == '/login':
            sid = self._new_sid()
            self._send(200, '<html><body><h1>Logged in</h1></body></html>',
                       extra=[('Set-Cookie', f'session={sid}; Path=/; HttpOnly')])
            return
        if path == '/':
            searches = ''
            if sid:
                with LOCK:
                    slist = SESSIONS.get(sid, {}).get('searches', [])
                if slist:
                    items = ''.join(f'<li>{s}</li>' for s in slist)
                    searches = f'<h2>Recent searches</h2><ul>{items}</ul>'
            body = f'''<!DOCTYPE html>
<html><head><title>Blog</title></head>
<body>
<h1>Welcome</h1>
<form method="POST" action="/">
<input name="search" placeholder="Search...">
<input type="submit" value="Search">
</form>
{searches}
<p><a href="/my-account">My account</a></p>
</body></html>'''
            self._send(200, body)
            return
        if path == '/my-account':
            if not sid:
                self._send(302, '', extra=[('Location', '/login')])
                return
            body = f'''<!DOCTYPE html>
<html><head><title>My Account</title></head>
<body><h1>My Account</h1><p>Session: {sid}</p>
<p>CONGRATULATIONS - you are viewing your own account page.</p>
</body></html>'''
            self._send(200, body)
            return
        self._send(404, '<html><body><h1>404 Not Found</h1></body></html>')

    def do_POST(self):
        path = urlparse(self.path).path
        body = self._read_body()
        sid = self._sid()
        if path == '/':
            qs = parse_qs(body.decode('utf-8', 'replace'))
            q = qs.get('search', [''])[0]
            # If the body contains a smuggled request line (e.g. the victim's
            # "GET / HTTP/1.1\r\nCookie: session=..."), capture it as a
            # "search" so it is reflected in the recent-searches list.
            if b'HTTP/1.1' in body and not q:
                smuggled = body.decode('utf-8', 'replace').strip()
                q = smuggled
            if sid:
                with LOCK:
                    SESSIONS.setdefault(sid, {'searches': []})['searches'].append(q)
                    slist = SESSIONS[sid]['searches'][-5:]
            else:
                slist = []
            items = ''.join(f'<li>{s}</li>' for s in slist)
            page = f'''<!DOCTYPE html>
<html><head><title>Search</title></head>
<body>
<h1>Search Results</h1>
<p>{len(slist)} search results for '{q}'</p>
<h2>Recent searches</h2><ul>{items}</ul>
</body></html>'''
            self._send(200, page)
            return
        self._send(404, '<html><body><h1>404 Not Found</h1></body></html>')

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, fmt, *args):
        log(f'"{self.command} {self.path} {self.request_version}"', '-' , fmt % args if args else '')

if __name__ == '__main__':
    srv = ThreadingHTTPServer(('0.0.0.0', LISTEN_PORT), Handler)
    log(f'listening on :{LISTEN_PORT}')
    srv.serve_forever()
