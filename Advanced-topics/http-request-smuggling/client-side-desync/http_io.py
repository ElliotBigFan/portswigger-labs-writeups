#!/usr/bin/env python3
"""Shared buffered-socket HTTP/1.1 helpers for the client-side desync lab."""
import socket


class BufConn:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b''

    def _fill(self, n=65536):
        chunk = self.sock.recv(n)
        if not chunk:
            return False
        self.buf += chunk
        return True

    def read_line(self):
        while b'\r\n' not in self.buf:
            if not self._fill():
                line, self.buf = self.buf, b''
                return line
        line, _, self.buf = self.buf.partition(b'\r\n')
        return line

    def read_exact(self, n):
        while len(self.buf) < n:
            if not self._fill():
                data, self.buf = self.buf, b''
                return data
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def read_head(self):
        """Read status line + headers. Returns (status_code:int, headers:list[(bytes,bytes)], raw_head:bytes)."""
        raw = b''
        while True:
            line = self.read_line()
            raw += line + b'\r\n'
            if line == b'':
                break
        lines = raw.split(b'\r\n')
        status_line = lines[0]
        try:
            code = int(status_line.split(b' ')[1])
        except (IndexError, ValueError):
            code = 0
        headers = []
        for l in lines[1:]:
            if b':' in l:
                k, _, v = l.partition(b':')
                headers.append((k.strip(), v.strip()))
        return code, headers, raw

    def read_body(self, headers, is_head=False):
        if is_head:
            return b''
        cl = None
        te_chunked = False
        for k, v in headers:
            kl = k.lower()
            if kl == b'content-length':
                try:
                    cl = int(v)
                except ValueError:
                    pass
            if kl == b'transfer-encoding' and b'chunked' in v.lower():
                te_chunked = True
        if te_chunked:
            data = b''
            while True:
                line = self.read_line()
                if b';' in line:
                    line = line.split(b';')[0]
                try:
                    size = int(line.strip(), 16)
                except ValueError:
                    break
                if size == 0:
                    while True:
                        t = self.read_line()
                        if t == b'':
                            break
                    break
                data += self.read_exact(size)
                self.read_exact(2)
            return data
        if cl is not None:
            return self.read_exact(cl)
        return b''


def connect(port, host='127.0.0.1', timeout=10):
    s = socket.create_connection((host, port), timeout=timeout)
    return BufConn(s)
