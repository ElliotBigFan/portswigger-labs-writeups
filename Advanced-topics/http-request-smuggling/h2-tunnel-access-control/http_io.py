"""Shared buffered-socket HTTP/1.1 helpers for raw request crafting."""

import socket


class BufConn:
    def __init__(self, host, port, timeout=10):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf = b''

    def send(self, data):
        if isinstance(data, str):
            data = data.encode('latin-1')
        self.sock.sendall(data)

    def _fill(self, n=65536):
        chunk = self.sock.recv(n)
        if not chunk:
            raise ConnectionError('closed')
        self.buf += chunk

    def read_line(self):
        while b'\r\n' not in self.buf:
            self._fill()
        line, self.buf = self.buf.split(b'\r\n', 1)
        return line + b'\r\n'

    def read_exact(self, n):
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_head(self):
        """Read status line + headers. Returns (status_line, headers_dict, raw_head)."""
        status = self.read_line()
        headers = {}
        raw = status
        while True:
            line = self.read_line()
            raw += line
            if line == b'\r\n':
                break
            if b':' in line:
                k, v = line.split(b':', 1)
                headers[k.decode('latin-1').strip().lower()] = v.decode('latin-1').strip()
        return status, headers, raw

    def read_body(self, headers):
        if 'content-length' in headers:
            return self.read_exact(int(headers['content-length']))
        if headers.get('transfer-encoding', '').lower() == 'chunked':
            return self.read_chunked()
        # read until close
        out = self.buf
        self.buf = b''
        try:
            while True:
                self._fill()
                out += self.buf
                self.buf = b''
        except ConnectionError:
            pass
        return out

    def read_chunked(self):
        out = b''
        while True:
            line = self.read_line()
            size = int(line.strip().split(b';')[0], 16)
            if size == 0:
                # read trailers until empty line
                while True:
                    t = self.read_line()
                    if t == b'\r\n':
                        break
                break
            out += self.read_exact(size)
            self.read_line()  # trailing CRLF
        return out

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def parse_head(raw):
    """Parse raw HTTP head bytes into (status_line, headers_dict)."""
    text = raw.decode('latin-1', errors='replace')
    lines = text.split('\r\n')
    status = lines[0]
    headers = {}
    for line in lines[1:]:
        if not line:
            break
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers
