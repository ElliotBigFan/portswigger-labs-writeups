#!/usr/bin/env python3
"""Vulnerable server for the Client-side desync lab (EXPERT).

HTTP/1.1 keep-alive server. The crucial bug: on POST to `/` the server
IGNORES the Content-Length header — it responds immediately after reading
the headers, without consuming the body. The unconsumed body bytes stay in
the socket buffer and are parsed as the NEXT request on the same keep-alive
connection -> client-side desync (CL.0 at the browser level).

Routes:
  GET  /                     -> 302 redirect to /en
  GET  /en                   -> home page (blog list)
  GET  /en/post?postId=N     -> blog post page with comment form + comments
  POST /en/post/comment      -> store comment (gadget: reflects raw comment text)
  GET  /en/my-account        -> account page (needs session cookie)
  POST /en/login             -> set session cookie
  GET  /en/resources/...     -> static-ish

The victim bot is simulated in the verify script: it issues a normal
GET /en on the same connection right after the attacker's desync POST,
so the bot's request line + Cookie header land inside the attacker's
smuggled prefix and get stored as a comment.
"""
import os
import re
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '6500'))

SESSIONS = {}   # sid -> {'email': str}
COMMENTS = {}   # postId -> [comment_text, ...]
LOCK = threading.Lock()

USERS = ['wiener', 'carlos']

POSTS = {
    '1': {'title': 'First post', 'body': 'Hello world'},
    '2': {'title': 'Second post', 'body': 'Desync is real'},
    '3': {'title': 'Third post', 'body': 'Browser-powered attacks'},
}

def log(*a):
    print('[server]', *a, file=sys.stderr, flush=True)

def new_sid():
    sid = secrets.token_hex(16)
    with LOCK:
        SESSIONS[sid] = {'email': 'wiener@web-security-academy.net'}
    return sid

def csrf_for(sid):
    import hashlib
    return hashlib.md5(('csrf' + sid).encode()).hexdigest()

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'Apache/2.4.52'

    # ---- helpers -------------------------------------------------------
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
        """Normal body read honoring Content-Length (used on all endpoints
        EXCEPT the vulnerable one)."""
        cl = self.headers.get('Content-Length')
        if cl:
            try:
                n = int(cl)
            except ValueError:
                return b''
            return self.rfile.read(n) if n > 0 else b''
        return b''

    # ---- routes --------------------------------------------------------
    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query)
        sid = self._sid()

        if path == '/':
            # Redirect to /en — this is the CL.0-vulnerable endpoint:
            # the server responds to the redirect WITHOUT reading the body,
            # even when the client sent Content-Length > 0.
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
            # Comments are reflected RAW (no HTML escaping) — this is the
            # gadget that lets us store/display the smuggled request text.
            comment_html = ''.join(f'<div class="comment">{c}</div>' for c in comments)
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
            # ===== THE VULNERABILITY =====
            # POST / triggers a redirect in the real lab, and the server
            # responds WITHOUT reading the body, ignoring Content-Length.
            # We simulate: respond 302 immediately, leave body in socket.
            # (We do NOT call _read_body_cl here — that is the bug.)
            self._send(302, '', extra=[('Location', '/en')])
            return

        if path == '/en/post/comment':
            body = self._read_body_cl()
            qs = parse_qs(body.decode('utf-8', 'replace'))
            pid = qs.get('postId', ['1'])[0]
            comment = qs.get('comment', [''])[0]
            # The gadget: if the parsed body does not yield a 'comment' field
            # but the raw body contains an HTTP request line, store the RAW
            # body as the comment (this is what happens when a smuggled
            # follow-up request lands inside the comment POST's body).
            if not comment and b'HTTP/1.1' in body:
                comment = body.decode('utf-8', 'replace').strip()
            with LOCK:
                COMMENTS.setdefault(pid, []).append(comment)
            self._send(302, '', extra=[('Location', f'/en/post?postId={pid}#comments')])
            return

        if path == '/en/login':
            sid = new_sid()
            body = self._read_body_cl()
            self._send(200, '<html><body><h1>Logged in</h1></body></html>',
                       extra=[('Set-Cookie', f'session={sid}; Path=/; HttpOnly')])
            return

        # For any other POST, read the body normally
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
