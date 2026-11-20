#!/usr/bin/env python3
"""Hardened build of the 'Password reset poisoning via dangling markup' lab.

Three independent fixes, any one of which breaks the chain:

1. The reset link is built from a **configured canonical origin**
   (``PUBLIC_ORIGIN``), never from the request's ``Host`` header -- so a
   poisoned ``Host`` cannot reach the mail at all.
2. If an operator really must honour the incoming host, the port is validated
   against ``^[0-9]{1,5}$`` and the hostname against a strict character class,
   so ``'`` / ``<`` / ``"`` can never appear in the URL.
3. The link is HTML-escaped with ``html.escape(..., quote=True)`` before it is
   interpolated into the single-quoted ``href``, so even a hostile value stays
   inside the attribute and cannot open a dangling anchor.
"""
import hashlib
import html as html_mod
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get('PORT', '6921'))
MAIL_URL = os.environ.get('MAIL_URL', 'http://127.0.0.1:6922/email/receive')
MAIL_DOMAIN = os.environ.get('MAIL_DOMAIN', '127.0.0.1:6922')
# Fix 1: the origin used in mail is a configuration value, not request data.
PUBLIC_ORIGIN = os.environ.get('PUBLIC_ORIGIN', 'http://127.0.0.1:6921')

USERS = {
    'wiener': {'password': 'peter', 'email': 'wiener@' + MAIL_DOMAIN},
    'carlos': {'password': None, 'email': 'carlos@' + MAIL_DOMAIN},
}
SESSIONS = {}
LOCK = threading.Lock()

RESET_TEMPLATE = (
    "<p>Hello!</p>"
    "<p>Please <a href='{link}/login'>click here</a> to login with your "
    "new password: {password}</p>"
    "<p>Thanks,<br/>Support team</p>"
    "<i>This email has been scanned by the MacCarthy Email Security service</i>"
)

# Fix 2: strict validation if a dynamic host is ever used.
HOSTNAME_RE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9.\-]{0,252})$')
PORT_RE = re.compile(r'^[0-9]{1,5}$')


def log(msg):
    sys.stderr.write('[secure] %s\n' % msg)
    sys.stderr.flush()


def split_host(host):
    if not host:
        return '', ''
    if host.startswith('['):
        end = host.find(']')
        if end == -1:
            return host, ''
        rest = host[end + 1:]
        return host[:end + 1], rest[1:] if rest.startswith(':') else ''
    if ':' in host:
        hostname, _, port = host.partition(':')
        return hostname, port
    return host, ''


def host_is_allowed(host):
    """Both halves are validated; a non-numeric / out-of-range port is rejected."""
    hostname, port = split_host(host)
    if not HOSTNAME_RE.match(hostname):
        return False
    if port and not PORT_RE.match(port):
        return False
    if port:
        try:
            if not (0 < int(port) < 65536):
                return False
        except ValueError:
            return False
    return True


def base_url(host):
    """Fix 1 + 2: canonical origin wins; otherwise a strictly validated host."""
    if PUBLIC_ORIGIN:
        return PUBLIC_ORIGIN
    hostname, port = split_host(host)
    scheme = os.environ.get('LAB_SCHEME', 'http')
    if port:
        return '%s://%s:%s' % (scheme, hostname, port)
    return '%s://%s' % (scheme, hostname)


def deliver(to, sender, subject, body):
    data = urllib.parse.urlencode({'to': to, 'from': sender,
                                   'subject': subject, 'body': body,
                                   'sent': time.strftime('%Y-%m-%d %H:%M:%S +0000',
                                                         time.gmtime())}).encode()
    req = urllib.request.Request(MAIL_URL, data=data)
    try:
        urllib.request.urlopen(req, timeout=8).read()
    except Exception as exc:                                  # noqa: BLE001
        log('mail delivery failed: %s' % exc)


def send_reset_email(user, host):
    password = secrets.token_urlsafe(9)[:10]
    # Fix 3: escape for attribute context BEFORE interpolation.
    link = html_mod.escape(base_url(host), quote=True)
    body = RESET_TEMPLATE.format(link=link, password=password)
    with LOCK:
        USERS[user]['password'] = password
    log('reset for %s: link=%r password=%s' % (user, link, password))
    deliver(USERS[user]['email'], 'no-reply@' + MAIL_DOMAIN,
            'Account recovery', body)
    return password


STYLE = """<style>
body{font-family:system-ui,sans-serif;margin:2rem;max-width:56rem}
table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.4rem}
pre{background:#f4f4f4;padding:.6rem;white-space:pre-wrap;word-break:break-all}
</style>"""


def page(title, inner):
    return ('<!DOCTYPE html><html><head><meta charset="utf-8">'
            '<title>%s</title>%s</head><body><h1>%s</h1>%s</body></html>'
            % (html_mod.escape(title), STYLE, html_mod.escape(title), inner))


def csrf_for(sid):
    return hashlib.md5(('csrf' + sid).encode()).hexdigest()


LOGIN_FORM = """<form method="POST" action="/login">
<input name="username" placeholder="Username" autocomplete="off">
<input name="password" type="password" placeholder="Password">
<input type="hidden" name="csrf" value="%s">
<input type="submit" value="Log in"></form>
<p><a href="/forgot-password">Forgot password?</a></p>"""

FORGOT_FORM = """<form method="POST" action="/forgot-password">
<input name="username" placeholder="Username" autocomplete="off">
<input type="hidden" name="csrf" value="%s">
<input type="submit" value="Send reset email"></form>"""


class Handler(BaseHTTPRequestHandler):
    server_version = 'Academy-secure'
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        log('%s %s' % (self.address_string(), fmt % args))

    def _send(self, code, body, headers=None, ctype='text/html; charset=utf-8'):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def _sid(self):
        m = re.search(r'session=([^;]+)', self.headers.get('Cookie', ''))
        return m.group(1) if m else None

    def _authed(self):
        sid = self._sid()
        if not sid:
            return None
        with LOCK:
            return SESSIONS.get(sid)

    def _form(self):
        try:
            length = int(self.headers.get('Content-Length', '0') or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length else b''
        return parse_qs(raw.decode('utf-8', 'replace'))

    def do_GET(self):
        path = urlparse(self.path).path
        sid = self._sid() or secrets.token_hex(16)
        cookie = [('Set-Cookie', 'session=%s; Path=/; HttpOnly' % sid)]

        if path in ('/', '/login'):
            self._send(200, page('Login', LOGIN_FORM % csrf_for(sid)), cookie)
        elif path == '/forgot-password':
            self._send(200, page('Forgot password',
                                 FORGOT_FORM % csrf_for(sid)), cookie)
        elif path == '/my-account':
            user = self._authed()
            if not user:
                self._send(302, '', [('Location', '/login')])
                return
            self._send(200, page('My account',
                                 '<p>Your username is: %s</p>'
                                 '<p>Your email is: %s</p>'
                                 '<p><a href="/logout">Log out</a></p>'
                                 % (html_mod.escape(user),
                                    html_mod.escape(USERS[user]['email']))))
        elif path == '/logout':
            sid = self._sid()
            if sid:
                with LOCK:
                    SESSIONS.pop(sid, None)
            self._send(302, '', [('Location', '/login'),
                                 ('Set-Cookie',
                                  'session=; Path=/; Max-Age=0')])
        else:
            self._send(404, page('Not Found', '<p>404</p>'))

    def do_POST(self):
        path = urlparse(self.path).path
        form = self._form()
        sid = self._sid() or secrets.token_hex(16)

        if path == '/login':
            username = form.get('username', [''])[0]
            password = form.get('password', [''])[0]
            info = USERS.get(username)
            if info and info['password'] and info['password'] == password:
                new_sid = secrets.token_hex(16)
                with LOCK:
                    SESSIONS[new_sid] = username
                self._send(302, '', [('Location',
                                      '/my-account?id=%s' % username),
                                     ('Set-Cookie',
                                      'session=%s; Path=/; HttpOnly' % new_sid)])
            else:
                self._send(200, page('Login', LOGIN_FORM % csrf_for(sid) +
                                     '<p style="color:#b00">'
                                     'Invalid username or password</p>'))
        elif path == '/forgot-password':
            if form.get('csrf', [''])[0] != csrf_for(sid):
                self._send(400, page('Error', '<p>Invalid CSRF token</p>'))
                return
            username = form.get('username', [''])[0]
            if username not in USERS:
                self._send(200, page('Forgot password',
                                     FORGOT_FORM % csrf_for(sid) +
                                     '<p style="color:#b00">Unknown user</p>'))
                return
            host = self.headers.get('Host', '')
            if not host_is_allowed(host):
                self._send(400, page('Error', '<p>Invalid Host header</p>'))
                return
            send_reset_email(username, host)
            self._send(200, page('Forgot password',
                                 FORGOT_FORM % csrf_for(sid) +
                                 '<p>An email has been sent to your address.</p>'))
        else:
            self._send(404, page('Not Found', '<p>404</p>'))


def main():
    srv = ThreadingHTTPServer(('0.0.0.0', PORT), Handler)
    log('listening on :%d  public_origin=%s  mail=%s'
        % (PORT, PUBLIC_ORIGIN or '(incoming Host)', MAIL_URL))
    srv.serve_forever()


if __name__ == '__main__':
    main()
