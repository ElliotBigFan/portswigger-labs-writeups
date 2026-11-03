#!/usr/bin/env python3
"""Secure variant: POST /login2 checks the MFA code against the SESSION
user, not the client-supplied `verify` parameter. `verify` is ignored for
authorization; the session cookie is the single source of truth.
"""
import hashlib
import os
import re
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get('PORT', '6701'))
USERS = {
    'wiener': {'password': 'peter', 'email': 'wiener@lab.local'},
    'carlos': {'password': 'montoya', 'email': 'carlos@lab.local'},
}
SESSIONS = {}
AUTHED = {}
MFA_CODES = {}
INBOX = {}
LOCK = __import__('threading').Lock()


def log(msg):
    sys.stderr.write(f'[secure] {msg}\n')
    sys.stderr.flush()


def gen_mfa(username):
    code = f'{secrets.randbelow(10000):04d}'
    with LOCK:
        MFA_CODES[username] = (code, time.time())
        INBOX.setdefault(username, []).append(code)
    return code


PAGE_LOGIN = '''<!DOCTYPE html><html><head><title>Login</title></head><body>
<h1>Login</h1>
<form method="POST" action="/login">
  <input name="username" placeholder="Username">
  <input name="password" type="password" placeholder="Password">
  <input type="submit" value="Log in">
</form>
</body></html>'''

PAGE_LOGIN2 = '''<!DOCTYPE html><html><head><title>2FA</title></head><body>
<h1>Two-factor authentication</h1>
<form method="POST" action="/login2">
  <input name="mfa-code" placeholder="4-digit code" maxlength="4">
  <input type="submit" value="Submit">
</form>
</body></html>'''

PAGE_ACCOUNT = '''<!DOCTYPE html><html><head><title>My account</title></head><body>
<h1>My account</h1>
<p>Welcome, {user}!</p>
</body></html>'''


class Handler(BaseHTTPRequestHandler):
    server_version = 'Apache'
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        log(fmt % args)

    def _cookie_sid(self):
        c = self.headers.get('Cookie', '')
        m = re.search(r'session=([^;]+)', c)
        return m.group(1) if m else None

    def _send(self, code, body, headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def _read_body(self):
        cl = int(self.headers.get('Content-Length', '0') or 0)
        return self.rfile.read(cl) if cl else b''

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query)
        sid = self._cookie_sid()

        if path in ('/', '/login'):
            self._send(200, PAGE_LOGIN)
        elif path == '/login2':
            self._send(200, PAGE_LOGIN2)
        elif path == '/email':
            user = qs.get('user', [''])[0]
            with LOCK:
                codes = INBOX.get(user, [])
            self._send(200, '\n'.join(codes[-5:]) or '(no codes)',
                       content_type='text/plain') if False else self._send(
                200, '\n'.join(codes[-5:]) or '(no codes)')
            # plain text
        elif path == '/my-account':
            user = AUTHED.get(sid)
            if not user:
                self._send(302, '', [('Location', '/login')])
                return
            self._send(200, PAGE_ACCOUNT.format(user=user))
        elif path == '/logout':
            with LOCK:
                SESSIONS.pop(sid, None)
                AUTHED.pop(sid, None)
            self._send(302, '', [('Location', '/login'),
                                  ('Set-Cookie', 'session=; Path=/; Max-Age=0')])
        else:
            self._send(404, '<h1>404</h1>')

    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        body = self._read_body()
        post = parse_qs(body.decode('utf-8', 'replace'))
        sid = self._cookie_sid()

        if path == '/login':
            username = post.get('username', [''])[0]
            password = post.get('password', [''])[0]
            if username in USERS and USERS[username]['password'] == password:
                sid = secrets.token_hex(16)
                with LOCK:
                    SESSIONS[sid] = username
                gen_mfa(username)
                self._send(302, '', [('Location', '/login2'),
                                      ('Set-Cookie', f'session={sid}; Path=/; HttpOnly')])
            else:
                self._send(200, PAGE_LOGIN + '<p style="color:red">Invalid credentials</p>')
        elif path == '/login2':
            # FIX: derive the user from the session, ignore `verify` param.
            mfa = post.get('mfa-code', [''])[0]
            session_user = SESSIONS.get(sid)
            if not session_user:
                self._send(302, '', [('Location', '/login')])
                return
            with LOCK:
                expected = MFA_CODES.get(session_user, ('', 0))[0]
            log(f'login2 (secure): session_user={session_user} mfa={mfa}')
            if mfa and mfa == expected:
                with LOCK:
                    AUTHED[sid] = session_user
                self._send(302, '', [('Location', '/my-account')])
            else:
                self._send(200, PAGE_LOGIN2 + '<p style="color:red">Invalid code</p>')
        else:
            self._send(404, '<h1>404</h1>')


def main():
    srv = ThreadingHTTPServer(('0.0.0.0', PORT), Handler)
    log(f'listening on :{PORT}')
    srv.serve_forever()


if __name__ == '__main__':
    main()
