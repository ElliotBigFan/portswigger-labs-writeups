#!/usr/bin/env python3
"""Secure variant: always reads (or rejects) the body per Content-Length,
so no desync is possible. Same routes as server.py."""
import os
import re
import secrets
import sys
import threading
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '6501'))

SESSIONS = {}
COMMENTS = {}
LOCK = threading.Lock()

POSTS = {
    '1': {'title': 'First post', 'body': 'Hello world'},
    '2': {'title': 'Second post', 'body': 'Desync is real'},
    '3': {'title': 'Third post', 'body': 'Browser-powered attacks'},
}

def log(*a):
    print('[secure-server]', *a, file=sys.stderr, flush=True)

def new_sid():
    sid = secrets.token_hex(16)
    with LOCK:
        SESSIONS[sid] = {'email': 'wiener@web-security-academy.net'}
    return sid

def csrf_for(sid):
    return hashlib.md5(('csrf' + sid).encode()).hexdigest()

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'Apache/2.4.52'

    def _sid(self):
        c = self.headers.get('Cookie', '')
        m = re.search(r'session=([^;]+)', c)
        return m.group(1) if m else None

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

    def _read_body_cl(self):
        cl = self.headers.get('Content-Length')
        if cl:
            try:
                n = int(cl)
            except ValueError:
                return b''
            return self.rfile.read(n) if n > 0 else b''
        return b''

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query)
        sid = self._sid()

        if path == '/':
            # FIX: even on redirect, consume the body so the connection
            # stays in sync (no leftover bytes parsed as next request).
            self._read_body_cl()
            self._send(302, '', extra=[('Location', '/en')])
            return

        if path == '/en':
            posts = ''.join(
                f'<li><a href="/en/post?postId={pid}">{p["title"]}</a></li>'
                for pid, p in POSTS.items())
            body = f'''<!DOCTYPE html>
<html><head><title>Blog</title></head>
<body>
<h1>My Blog</h1>
<ul>{posts}</ul>
<p><a href="/en/my-account">My account</a></p>
</body></html>'''
            self._send(200, body)
            return

        if path == '/en/post':
            pid = qs.get('postId', ['1'])[0]
            post = POSTS.get(pid, POSTS['1'])
            with LOCK:
                comments = COMMENTS.get(pid, [])
            comment_html = ''.join(
                f'<div class="comment">{c.replace("<", "&lt;").replace(">", "&gt;")}</div>'
                for c in comments)
            csrf = csrf_for(sid) if sid else ''
            body = f'''<!DOCTYPE html>
<html><head><title>{post['title']}</title></head>
<body>
<h1>{post['title']}</h1>
<p>{post['body']}</p>
<h2>Comments</h2>
{comment_html}
<h3>Leave a comment</h3>
<form method="POST" action="/en/post/comment">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="postId" value="{pid}">
<input name="name" placeholder="Name">
<input name="email" placeholder="Email">
<input name="website" placeholder="Website">
<textarea name="comment"></textarea>
<input type="submit" value="Post comment">
</form>
</body></html>'''
            self._send(200, body)
            return

        if path == '/en/my-account':
            if not sid:
                self._send(302, '', extra=[('Location', '/en')])
                return
            with LOCK:
                email = SESSIONS.get(sid, {}).get('email', 'unknown')
            body = f'''<!DOCTYPE html>
<html><head><title>My Account</title></head>
<body>
<h1>My Account</h1>
<p>Email: {email}</p>
<p>Session: {sid}</p>
<p>CONGRATULATIONS - you are viewing your own account page.</p>
</body></html>'''
            self._send(200, body)
            return

        if path == '/en/login':
            sid = new_sid()
            self._send(200, '<html><body><h1>Logged in</h1></body></html>',
                       extra=[('Set-Cookie', f'session={sid}; Path=/; HttpOnly')])
            return

        if path.startswith('/en/resources'):
            self._send(200, 'static resource', ctype='text/plain')
            return

        self._send(404, '<html><body><h1>404 Not Found</h1></body></html>')

    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        sid = self._sid()

        if path == '/':
            # FIX: always read the body before responding
            self._read_body_cl()
            self._send(302, '', extra=[('Location', '/en')])
            return

        if path == '/en/post/comment':
            body = self._read_body_cl()
            qs = parse_qs(body.decode('utf-8', 'replace'))
            pid = qs.get('postId', ['1'])[0]
            comment = qs.get('comment', [''])[0]
            with LOCK:
                COMMENTS.setdefault(pid, []).append(comment)
            self._send(302, '', extra=[('Location', f'/en/post?postId={pid}#comments')])
            return

        if path == '/en/login':
            sid = new_sid()
            self._read_body_cl()
            self._send(200, '<html><body><h1>Logged in</h1></body></html>',
                       extra=[('Set-Cookie', f'session={sid}; Path=/; HttpOnly')])
            return

        self._read_body_cl()
        self._send(404, '<html><body><h1>404 Not Found</h1></body></html>')

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, fmt, *args):
        log(f'"{self.command} {self.path} {self.request_version}" -',
            fmt % args if args else '')

if __name__ == '__main__':
    srv = ThreadingHTTPServer(('0.0.0.0', LISTEN_PORT), Handler)
    log(f'listening on :{LISTEN_PORT}')
    srv.serve_forever()
