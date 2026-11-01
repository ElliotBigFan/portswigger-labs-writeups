"""Shared buffered-socket HTTP/1.1 helpers for raw request crafting."""

import socket


class BufConn:
    """Buffered wrapper around a raw socket. Can wrap an existing socket via from_socket()."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b''

    @classmethod
    def connect(cls, host, port, timeout=10):
        return cls(socket.create_connection((host, port), timeout=timeout))

    def send(self, data):
        if isinstance(data, str):
            data = data.encode('latin-1')
        self.sock.sendall(data)

    def _fill(self, n=65536):
        try:
            chunk = self.sock.recv(n)
        except socket.timeout:
            raise ConnectionError('timeout')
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
        """Read status line + headers. Returns (status_code_int, headers_list, raw_head_bytes).
        headers_list is a list of (name_str, value_str) preserving order and case."""
        status_line = self.read_line()
        raw = status_line
        headers = []
        while True:
            line = self.read_line()
            raw += line
            if line == b'\r\n':
                break
            if b':' in line:
                k, v = line.split(b':', 1)
                headers.append((k.decode('latin-1').strip(), v.decode('latin-1').strip()))
        # Parse status code from status line e.g. "HTTP/1.1 200 OK"
        parts = status_line.decode('latin-1').strip().split(None, 2)
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        return code, headers, raw

    def read_body(self, headers, is_head=False):
        """Read body based on headers list of (name, value)."""
        if is_head:
            return b''
        # collect ALL header values (duplicates included)
        cls = [v for k, v in headers if k.lower() == 'content-length']
        if cls:
            return self.read_exact(int(cls[0]))
        tes = [v for k, v in headers if k.lower() == 'transfer-encoding']
        if tes and 'chunked' in tes[0].lower():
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
                while True:
                    t = self.read_line()
                    if t == b'\r\n':
                        break
                break
            out += self.read_exact(size)
            self.read_line()
        return out

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# --- Module-level convenience functions operating on a BufConn ---

def read_head(bc):
    """Read head from BufConn. Returns raw head bytes (status line + headers + CRLF)."""
    raw = b''
    raw += bc.read_line()
    while True:
        line = bc.read_line()
        raw += line
        if line == b'\r\n':
            break
    return raw


def parse_head(raw):
    """Parse raw head bytes -> (status_code_int, headers_list)."""
    text = raw.decode('latin-1', errors='replace')
    lines = text.split('\r\n')
    status_line = lines[0]
    parts = status_line.split(None, 2)
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    headers = []
    for line in lines[1:]:
        if not line:
            break
        if ':' in line:
            k, v = line.split(':', 1)
            headers.append((k.strip(), v.strip()))
    return code, headers


def read_body(bc, headers):
    """Read body from BufConn given headers list."""
    return bc.read_body(headers)
