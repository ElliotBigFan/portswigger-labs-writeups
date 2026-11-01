#!/usr/bin/env python3
"""
Back-end server for the H2 request-tunnelling web cache poisoning lab.

Routes:
  /                     -> home page (reflects nothing, cached by front-end)
  /post?postId=N        -> blog post page
  /resources?path       -> 302 redirect to /resources/<path>/ (REFLECTS the query unencoded in Location)
  /login                -> login page
  /admin                -> admin panel (needs admin session)
  /admin/delete?username= -> delete user (needs admin)
  /resources/*          -> static resources

USERS = {'administrator', 'wiener', 'carlos'}
"""
import sys
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

LISTEN_PORT = int(os.environ.get('LISTEN_PORT', '6210'))
FRONTEND_KEY = os.environ.get('FRONTEND_KEY', 'lab-frontend-key-12345')
USERS = {'administrator', 'wiener', 'carlos'}

HOME_PAGE = '''<!DOCTYPE html>
<html><head><title>Blog</title></head>
<body>
<h1>Welcome to the blog</h1>
<p>This is the home page. It is cached for 30 seconds.</p>
</body></html>
'''

def blog_post(post_id):
    return f'''<!DOCTYPE html>
<html><head><title>Post {post_id}</title></head>
<body>
<h1>Blog post {post_id}</h1>
<p>Some interesting content for post {post_id}.</p>
</body></html>
'''


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'Backend/1.0'

    def log_message(self, fmt, *args):
        print(f'[backend] {self.client_address[0]} - {fmt % args}', file=sys.stderr)

    def handle_one_request(self):
        """Override to uppercase method and version from the raw request line,
        so tunnelled (lowercased-by-h2) requests are handled correctly."""
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if len(self.raw_requestline) > 65536:
                self.requestline = ''
                self.request_version = ''
                self.command = ''
                self.send_error(414)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            # Uppercase method and HTTP version (h2 lowercases them in tunnelled requests)
            words = self.requestline.split()
            if words:
                words[0] = words[0].upper()
                if len(words) >= 3 and words[-1].lower().startswith('http/'):
                    words[-1] = words[-1].upper()
                self.requestline = ' '.join(words)
                self.command = words[0]
                if len(words) >= 3:
                    self.request_version = words[-1]
            mname = 'do_' + self.command
            if not hasattr(self, mname):
                self.send_error(501, "Unsupported method (%r)" % self.command)
                return
            method = getattr(self, mname)
            method()
            self.wfile.flush()
        except Exception as e:
            print(f'[backend] error in handle_one_request: {e}', file=sys.stderr)
            self.close_connection = True

    def _is_admin(self):
        """Admin = session cookie 'session=admin-session-token' OR forged headers."""
        cookie = self.headers.get('Cookie', '')
        if 'session=admin-session-token' in cookie:
            return True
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
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            # VULNERABILITY (lab-specific): for HEAD requests, we still write the
            # body to the wire. A real backend would suppress it, but this lab's
            # backend doesn't — which is what lets the tunnelled second response
            # (or the HEAD body itself) leak into the front-end's cache when the
            # :path CRLF injection smuggles a second request onto the same
            # backend connection.
            self.wfile.write(body)
            self.wfile.flush()
            # Keep connection alive so the front-end can read a tunnelled
            # second response on the same backend connection.
            self.close_connection = False
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _read_body(self):
        cl = self.headers.get('Content-Length')
        if cl:
            try:
                n = int(cl)
                if n > 0 and n < 10 * 1024 * 1024:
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
                pass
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

        if path == '/' or path == '':
            self._send(200, HOME_PAGE)

        elif path == '/post':
            post_id = query.get('postId', ['1'])[0]
            self._send(200, blog_post(post_id))

        elif path == '/resources':
            # VULNERABILITY: reflects the raw query string unencoded in Location header
            # e.g. /resources?x=<script>alert(1)</script> -> Location: /resources/?x=<script>alert(1)</script>
            raw_query = parsed.query
            self._send(302, b'', extra_headers=[('Location', f'/resources/?{raw_query}')])

        elif path == '/login':
            self._send(200, '<!DOCTYPE html><html><body><h1>Login</h1></body></html>')

        elif path == '/admin':
            if self._is_admin():
                users = ', '.join(sorted(USERS))
                links = ' '.join(f'<a href="/admin/delete?username={u}">Delete {u}</a>' for u in sorted(USERS))
                self._send(200, f'<!DOCTYPE html><html><head><title>Admin Panel</title></head><body><h1>Admin Panel</h1><p>Users: {users}</p>{links}</body></html>')
            else:
                self._send(403, '<!DOCTYPE html><html><body><h1>Forbidden</h1></body></html>')

        elif path == '/admin/delete':
            if self._is_admin():
                username = query.get('username', [''])[0]
                if username in USERS:
                    USERS.discard(username)
                    self._send(200, f'<!DOCTYPE html><html><body><p>User {username} deleted.</p></body></html>')
                else:
                    self._send(404, '<!DOCTYPE html><html><body><p>User not found.</p></body></html>')
            else:
                self._send(403, '<!DOCTYPE html><html><body><h1>Forbidden</h1></body></html>')

        elif path.startswith('/resources/'):
            self._send(200, '// static resource', content_type='application/javascript')

        else:
            self._send(404, '<!DOCTYPE html><html><body><h1>404 Not Found</h1></body></html>')


if __name__ == '__main__':
    server = ThreadingHTTPServer(('0.0.0.0', LISTEN_PORT), Handler)
    print(f'[backend] HTTP/1.1 back-end listening on port {LISTEN_PORT}', file=sys.stderr)
    print(f'[backend] Users: {sorted(USERS)}', file=sys.stderr)
    server.serve_forever()
