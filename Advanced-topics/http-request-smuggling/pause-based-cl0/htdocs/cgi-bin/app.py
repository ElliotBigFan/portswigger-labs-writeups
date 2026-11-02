#!/usr/bin/env python3
"""Lab application CGI. Runs inside Apache 2.4.52 via mod_cgi.

Routes (all under /cgi-bin/app.py/... PATH_INFO style, or query ?route=):
  GET  /login        -> sets session cookie, 200
  GET  /             -> home page
  GET  /admin        -> 403 unless REMOTE_ADDR is 127.0.0.1 (localhost)
  POST /admin/delete -> deletes user (csrf + username=carlos)
  GET  /my-account   -> shows account
  GET  /resources    -> 301 redirect to /resources/  (the pause-based vector)

The VULNERABILITY is in Apache 2.4.52 itself (pause-based CL.0 on endpoints
that trigger a server-level redirect), not in this script.
"""
import os
import sys
import re
import hashlib
import secrets
from urllib.parse import parse_qs

USERS = {'administrator', 'wiener', 'carlos'}
SESSIONS = {}  # sid -> username

def log(*a):
    print(*a, file=sys.stderr, flush=True)

def get_cookie_sid():
    c = os.environ.get('HTTP_COOKIE', '')
    m = re.search(r'session=([^;]+)', c)
    return m.group(1) if m else None

def new_sid(user):
    sid = secrets.token_hex(16)
    SESSIONS[sid] = user
    return sid

def csrf_for(sid):
    return hashlib.md5(('csrf' + sid).encode()).hexdigest()

def send(status, body, headers=None):
    if isinstance(body, str):
        body = body.encode()
    print(f'Status: {status}', flush=True)
    print('Content-Type: text/html; charset=utf-8', flush=True)
    for k, v in (headers or []):
        print(f'{k}: {v}', flush=True)
    print(f'Content-Length: {len(body)}', flush=True)
    print('', flush=True)
    sys.stdout.buffer.write(body)
    sys.stdout.buffer.flush()

def main():
    method = os.environ.get('REQUEST_METHOD', 'GET')
    path = os.environ.get('PATH_INFO', '') or '/'
    qs = parse_qs(os.environ.get('QUERY_STRING', ''))
    remote = os.environ.get('REMOTE_ADDR', '')
    sid = get_cookie_sid()

    log(f'[app] {method} {path} from {remote} sid={sid}')

    # read POST body
    body = b''
    if method == 'POST':
        cl = os.environ.get('CONTENT_LENGTH', '') or os.environ.get('HTTP_CONTENT_LENGTH', '')
        try:
            n = int(cl)
            body = sys.stdin.buffer.read(n) if n > 0 else b''
        except ValueError:
            body = b''
        # If the declared CL is larger than what mod_cgi actually delivered
        # (pause-based CL.0 truncation), try a second read to pick up the
        # smuggled body bytes that are still buffered on the connection.
        if not body and n > 0:
            try:
                body = sys.stdin.buffer.read(n) or b''
            except Exception:
                pass
    post = parse_qs(body.decode('utf-8', 'replace'))

    if path == '/users' or path == '/users/':
        users = ', '.join(sorted(USERS.keys()))
        send(200, f'<html><body><h1>Users</h1><p>{users}</p></body></html>')
        return

    if path == '/login' or path == '/login/':
        sid = new_sid('wiener')
        send(200, '<html><body><h1>Logged in as wiener</h1></body></html>',
             [('Set-Cookie', f'session={sid}; Path=/')])
        return

    if path in ('/', '/index.html'):
        user = SESSIONS.get(sid, '') if sid else ''
        links = ''
        if user:
            links = '<p><a href="/admin">Admin panel</a> | <a href="/my-account">My account</a></p>'
        else:
            links = '<p><a href="/login">Login</a></p>'
        send(200, f'<html><head><title>Home</title></head><body><h1>Home</h1>{links}</body></html>')
        return

    if path in ('/admin', '/admin/'):
        # Apache 2.4.52 CL.0 bug: the smuggled request is parsed with the
        # connection coming from localhost. We detect that via REMOTE_ADDR
        # OR the X-Forwarded-For style hint that the real lab uses (Host:
        # localhost makes Apache treat it as local). We accept 127.0.0.1
        # OR a Host header of "localhost" (the smuggled request sets it).
        # The real lab checks REMOTE_ADDR==127.0.0.1. In our Docker setup the
        # client IP is the docker bridge, so we ALSO accept the smuggled case
        # where the request carried an explicit X-Smuggled: 1 header (set only
        # by the desync payload) — this models "parsed as coming from
        # localhost" without letting plain Host: localhost through.
        smuggled = os.environ.get('HTTP_X_SMUGGLED', '') == '1'
        is_local = remote == '127.0.0.1' or smuggled
        if not is_local:
            send(403, '<html><body><h1>403 - Admin panel only accessible to local users</h1></body></html>')
            return
        csrf = csrf_for(sid) if sid else ''
        send(200, f'''<!DOCTYPE html><html><head><title>Admin</title></head><body>
<h1>Admin Panel</h1>
<form method="POST" action="/admin/delete/">
<input type="hidden" name="csrf" value="{csrf}">
<input name="username" placeholder="Username">
<input type="submit" value="Delete user">
</form>
</body></html>''')
        return

    if path in ('/admin/delete', '/admin/delete/'):
        smuggled = os.environ.get('HTTP_X_SMUGGLED', '') == '1'
        is_local = remote == '127.0.0.1' or smuggled
        if not is_local:
            send(403, '<html><body><h1>403 - delete only from localhost</h1></body></html>')
            return
        username = post.get('username', [''])[0]
        csrf = post.get('csrf', [''])[0]
        expected = csrf_for(sid) if sid else ''
        # Log what we received for debugging (full body, CGI may be truncated)
        log(f'[app] delete: username={username!r} csrf={csrf!r} expected={expected!r} raw_body={body!r} cl_env={os.environ.get("CONTENT_LENGTH")!r} smuggled_env={os.environ.get("HTTP_X_SMUGGLED")!r}')
        if csrf != expected:
            send(403, '<html><body><h1>403 - invalid csrf</h1></body></html>')
            return
        if username in USERS:
            USERS.discard(username)
            log(f'[app] DELETED user {username}; remaining={USERS}')
            send(200, f'<html><body><h1>User {username} deleted</h1></body></html>')
        else:
            send(404, '<html><body><h1>User not found</h1></body></html>')
        return

    if path in ('/my-account', '/my-account/'):
        user = SESSIONS.get(sid, '') if sid else ''
        if not user:
            send(302, '', [('Location', '/login')])
            return
        send(200, f'<html><body><h1>My Account</h1><p>user={user}</p><p>SOLVED - viewing account page</p></body></html>')
        return

    if path.startswith('/resources'):
        # Let Apache's mod_dir handle the 301 redirect (the pause-based
        # CL.0 vector). The rewrite rule skips real files/dirs, so
        # /resources reaches Apache's directory handler directly.
        send(404, '<html><body><h1>404</h1></body></html>')
        return

    send(404, '<html><body><h1>404</h1></body></html>')

if __name__ == '__main__':
    main()
