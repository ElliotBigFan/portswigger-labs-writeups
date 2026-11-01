#!/usr/bin/env python3
"""
Back-end server for: "Bypassing access controls via HTTP/2 request tunnelling" (EXPERT)

Plain HTTP/1.1 server that:
  - Serves a blog-like app with / (search), /login, /admin, /admin/delete
  - Trusts front-end-injected auth headers:
      X-SSL-VERIFIED: 1
      X-SSL-CLIENT-CN: administrator
      X-FRONTEND-KEY: <valid key>
  - Admin panel at /admin requires all three auth headers to be valid
  - /admin/delete?username=carlos deletes the user carlos

VULNERABILITY: The back-end blindly trusts these headers (they should only
come from a trusted TLS-terminating proxy). An attacker who can inject them
(via request tunnelling) can bypass access control.
"""

import os
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '5411'))
FRONTEND_KEY = os.environ.get('FRONTEND_KEY', 'lab-frontend-key-12345')

USERS = {'administrator', 'wiener', 'carlos'}

class BackendHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def handle_one_request(self):
        # Override: normalize lowercase 'http/1.1' in the request line before
        # parsing. The h2 library lowercases header names when encoding, so a
        # smuggled request embedded in a CRLF-injected header name arrives with
        # a lowercase version token that the stdlib parser rejects with 400.
        # Real back-ends behind HTTP/2 downgraders often accept this.
        import http.server as _hs
        raw = self.rfile.readline(65537)
        if not raw:
            self.close_connection = True
            return
        if len(raw) > 65536:
            self.requestline = ''
            self.request_version = ''
            self.command = ''
            self.send_error(414)
            return
        line = raw.decode('latin-1', errors='replace')
        words = line.split()
        if len(words) >= 3:
            # Normalize method to uppercase (h2 lowercases header names, and a
            # smuggled request inside a CRLF-injected name inherits that case)
            words[0] = words[0].upper()
            # Normalize version to uppercase
            if words[-1].lower().startswith('http/'):
                words[-1] = words[-1].upper()
            line = ' '.join(words) + '\r\n'
            raw = line.encode('latin-1')
        self.raw_requestline = raw
        if not self.parse_request():
            return
        mname = 'do_' + self.command
        if not hasattr(self, mname):
            self.send_error(501, 'Unsupported method (%r)' % self.command)
            return
        getattr(self, mname)()
        self.wfile.flush()

    def log_message(self, fmt, *args):
        print(f'[backend] {self.client_address[0]} - {fmt % args}', file=sys.stderr)

    def _is_admin(self):
        """Check if the request has valid admin auth headers (injected by front-end).
        email.Message.get() returns the FIRST occurrence of a header. When the
        smuggled request carries its own forged headers (x-ssl-verified: 1 etc.)
        followed by the front-end's appended ones (X-SSL-VERIFIED: 0 etc.), the
        first occurrence wins — which is the attacker's forged value.
        """
        # get_all returns ALL occurrences; check if ANY has the admin values
        verified_all = self.headers.get_all('X-SSL-VERIFIED', [])
        cn_all = self.headers.get_all('X-SSL-CLIENT-CN', [])
        key_all = self.headers.get_all('X-FRONTEND-KEY', [])
        # VULNERABILITY: if any occurrence of the headers matches admin, allow.
        # A secure backend would only look at the LAST (proxy-appended) value.
        for v, c, k in zip(
            verified_all + [''] * max(0, len(cn_all) - len(verified_all)),
            cn_all + [''] * max(0, len(verified_all) - len(cn_all)),
            key_all + [''] * max(0, len(verified_all) - len(key_all)),
        ):
            if v == '1' and c == 'administrator' and k == FRONTEND_KEY:
                return True
        # Also check single-value get (first occurrence) for normal requests
        verified = self.headers.get('X-SSL-VERIFIED', '')
        cn = self.headers.get('X-SSL-CLIENT-CN', '')
        key = self.headers.get('X-FRONTEND-KEY', '')
        return verified == '1' and cn == 'administrator' and key == FRONTEND_KEY

    def _send(self, code, body, content_type='text/html', extra_headers=None):
        if isinstance(body, str):
            body = body.encode('utf-8')
        try:
            self.send_response(code)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)
        except (ConnectionAbortedError, BrokenPipeError, ConnectionResetError):
            pass  # client/front-end closed early — safe to ignore

    def _read_body(self):
        # VULNERABILITY: uses the FIRST Content-Length header value.
        # A smuggled CL in an injected header (appearing before the real one)
        # makes us read too many bytes — the extra bytes are the front-end's
        # auth headers + the smuggled second request.
        # NOTE: BaseHTTPRequestHandler.parse_request() reads headers into
        # self.headers (email.Message) but does NOT read the body. So we read
        # it here with the smuggled CL.
        cl = self.headers.get('Content-Length')
        if cl:
            try:
                n = int(cl)
                if n <= 0 or n > 10 * 1024 * 1024:
                    return b''
                # Read exactly n bytes (blocking) — consumes smuggled data too
                data = b''
                remaining = n
                self.connection.settimeout(5)
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        break
                    data += chunk
                    remaining -= len(chunk)
                return data
            except Exception:
                return b''
        return b''

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def _handle(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        body = self._read_body()

        # Log all headers for debugging (shows tunnelled headers)
        if path.startswith('/admin') or 'search' in query or self.command == 'HEAD':
            all_headers = '\n'.join(f'  {k}: {v}' for k, v in self.headers.items())
            is_admin = self._is_admin()
            print(f'[backend] {self.command} {self.path} is_admin={is_admin}\n{all_headers}', file=sys.stderr)

        if path == '/':
            search = query.get('search', [''])[0]
            # If search param came from POST body (tunnelled), parse it
            if not search and body:
                try:
                    body_str = body.decode('utf-8', errors='replace')
                    # The smuggled body contains 'search=: x\r\nX-SSL-VERIFIED: 0\r\n...'
                    # parse_qs splits on '&' and '='. The '\r\n' acts as part of the value.
                    # We want the search value to contain the leaked headers.
                    body_params = parse_qs(body_str, keep_blank_values=True)
                    search = body_params.get('search', [''])[0]
                except Exception:
                    pass
            # Also check raw body for header leakage (when body is not valid query string)
            if body and (b'X-FRONTEND-KEY' in body or b'X-SSL' in body):
                body_str = body.decode('utf-8', errors='replace')
                # Extract everything after 'search=' up to the first '&' or end
                if 'search=' in body_str:
                    leaked = body_str.split('search=', 1)[1]
                    leaked = leaked.split('&', 1)[0]
                    search = (search + ' | LEAKED: ' + leaked) if search else ('LEAKED: ' + leaked)
            # REFLECTION VECTOR: the search value is reflected raw into HTML.
            html = f'''<!DOCTYPE html>
<html><head><title>Search</title></head>
<body>
<h1>Search Results</h1>
<p>0 search results for '{search}'</p>
</body></html>'''
            self._send(200, html)

        elif path == '/login':
            html = '''<!DOCTYPE html>
<html><head><title>Login</title></head>
<body><h1>Login Page</h1>
<form method="POST" action="/login">
<input name="username"><input name="password" type="password">
<input type="submit" value="Log in">
</form></body></html>'''
            self._send(200, html)

        elif path == '/admin':
            if self._is_admin():
                users_str = ', '.join(sorted(USERS))
                delete_links = ''.join(
                    f'<a href="/admin/delete?username={u}">Delete {u}</a> '
                    for u in sorted(USERS) if u != 'administrator'
                )
                html = f'''<!DOCTYPE html>
<html><head><title>Admin Panel</title></head>
<body><h1>Admin Panel</h1>
<p>Users: {users_str}</p>
{delete_links}
</body></html>'''
                self._send(200, html)
            else:
                self._send(403, '<h1>403 Forbidden</h1><p>Admin access requires client certificate.</p>')

        elif path == '/admin/delete':
            if self._is_admin():
                username = query.get('username', [''])[0]
                if username in USERS and username != 'administrator':
                    USERS.discard(username)
                    self._send(200, f'<h1>User {username} deleted</h1>')
                else:
                    self._send(400, f'<h1>Cannot delete {username}</h1>')
            else:
                self._send(403, '<h1>403 Forbidden</h1>')

        elif path == '/resources':
            self._send(302, '', extra_headers={'Location': '/resources/'})

        else:
            self._send(404, '<h1>404 Not Found</h1>')

def main():
    # Use ThreadingHTTPServer so multiple connections work concurrently
    # (needed for tunnelling: HEAD /login occupies one connection while the
    # tunnelled GET /admin rides on the same back-end connection)
    from http.server import ThreadingHTTPServer
    server = ThreadingHTTPServer(('0.0.0.0', LISTEN_PORT), BackendHandler)
    server.daemon_threads = True
    print(f'[backend] HTTP/1.1 back-end listening on port {LISTEN_PORT}', flush=True)
    print(f'[backend] Valid X-FRONTEND-KEY: {FRONTEND_KEY}', flush=True)
    print(f'[backend] Users: {sorted(USERS)}', flush=True)
    server.serve_forever()

if __name__ == '__main__':
    main()
