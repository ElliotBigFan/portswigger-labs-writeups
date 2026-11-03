#!/usr/bin/env python3
"""Vulnerable server for the '2FA broken logic' lab (PRACTITIONER).

Flaw: POST /login2 uses the client-supplied `verify` parameter to decide
WHICH USER's 2FA code is being checked. An attacker can log in with their
own credentials, then set verify=carlos so the server generates a 2FA code
for carlos and accepts any brute-forced code against carlos's session.

Also models the email server: GET /email?user=<name> returns the latest
2FA code sent to that user's inbox.
"""
import hashlib
import os
import re
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get('PORT', '6700'))
USERS = {
    'wiener': {'password': 'peter', 'email': 'wiener@lab.local'},
    'carlos': {'password': 'montoya', 'email': 'carlos@lab.local'},
}
# sessions: sid -> username (stage 1: logged in, pending 2FA)
SESSIONS = {}
# authed: sid -> username (stage 2: 2FA passed)
AUTHED = {}
# mfa codes: username -> (code, generated_at)
MFA_CODES = {}
# email inbox: username -> list of codes
INBOX = {}
LOCK = __import__('threading').Lock()


def log(msg):
    sys.stderr.write(f'[server] {msg}\n')
    sys.stderr.flush()


def gen_mfa(username):
    code = f'{secrets.randbelow(10000):04d}'
    with LOCK:
        MFA_CODES[username] = (code, time.time())
        INBOX.setdefault(username, []).append(code)
    log(f'MFA code for {username}: {code}')
    return code


def csrf_for(sid):
    return hashlib.md5(('csrf' + sid).encode()).hexdigest()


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
<p>Check your email for the verification code.</p>
<form method="POST" action="/login2">
  <input type="hidden" name="verify" value="{verify}">
  <input name="mfa-code" placeholder="4-digit code" maxlength="4">
  <input type="submit" value="Submit">
</form>
</body></html>'''

PAGE_ACCOUNT = '''<!DOCTYPE html><html><head><title>My account</title></head><body>
<h1>My account</h1>
<p>Welcome, {user}!</p>
<p>Your email: {email}</p>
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

    def _send(self, code, body, headers=None, content_type='text/html; charset=utf-8'):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', content_type)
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

        if path == '/':
            self._send(200, PAGE_LOGIN)
        elif path == '/login':
            self._send(200, PAGE_LOGIN)
        elif path == '/login2':
            # VULN: the verify param decides whose MFA is checked.
            verify = qs.get('verify', [''])[0]
            # If a session exists for sid but user not authed, show 2FA page.
            # The official lab: GET /login2 with verify=carlos generates a
            # temporary 2FA code for carlos.
            if verify and verify in USERS:
                gen_mfa(verify)
            user = SESSIONS.get(sid, verify) if sid else verify
            self._send(200, PAGE_LOGIN2.format(verify=verify or user or ''))
        elif path == '/email':
            # Simulated email server: ?user=carlos returns carlos's latest code
            user = qs.get('user', [''])[0]
            with LOCK:
                codes = INBOX.get(user, [])
            body = '\n'.join(codes[-5:]) if codes else '(no codes)'
            self._send(200, body, content_type='text/plain')
        elif path == '/my-account':
            user = AUTHED.get(sid)
            if not user:
                self._send(302, '', [('Location', '/login')])
                return
            info = USERS[user]
            self._send(200, PAGE_ACCOUNT.format(user=user, email=info['email']))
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
                # Generate MFA code for this user (sent to their email)
                gen_mfa(username)
                self._send(302, '', [('Location', f'/login2?verify={username}'),
                                      ('Set-Cookie', f'session={sid}; Path=/; HttpOnly')])
            else:
                self._send(200, PAGE_LOGIN + '<p style="color:red">Invalid credentials</p>')
        elif path == '/login2':
            # VULN: verify param determines whose MFA code is checked,
            # NOT the session user. Attacker sets verify=carlos.
            verify = post.get('verify', [''])[0]
            mfa = post.get('mfa-code', [''])[0]
            with LOCK:
                expected = MFA_CODES.get(verify, ('', 0))[0]
            log(f'login2: verify={verify} mfa={mfa} expected={expected} sid={sid}')
            if verify in USERS and mfa and mfa == expected:
                with LOCK:
                    AUTHED[sid] = verify
                self._send(302, '', [('Location', '/my-account')])
            else:
                self._send(200, PAGE_LOGIN2.format(verify=verify) +
                           '<p style="color:red">Invalid code</p>')
        else:
            self._send(404, '<h1>404</h1>')


def main():
    srv = ThreadingHTTPServer(('0.0.0.0', PORT), Handler)
    log(f'listening on :{PORT}')
    srv.serve_forever()


if __name__ == '__main__':
    main()
