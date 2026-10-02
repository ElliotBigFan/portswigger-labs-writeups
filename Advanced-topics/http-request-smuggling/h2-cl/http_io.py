#!/usr/bin/env python3
"""
Buffered HTTP/1.1 connection helpers shared by the front-end and back-end.

The buffer is the key to request smuggling: bytes that arrive in the same TCP
segment as the current request (or that the CURRENT framing deliberately does
not consume) stay in `self.buf` and are parsed as the NEXT request/response
on the same connection. The front-end (CL-only) and the back-end
(TE/chunked-aware) therefore disagree on framing, which is the desync.
"""


class BufConn:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    # ── low-level reads ──────────────────────────────────────────────────
    def _fill(self):
        data = self.sock.recv(65536)
        if not data:
            raise ConnectionError("connection closed")
        self.buf += data

    def read_head(self):
        """Read until CRLFCRLF; return the head bytes (marker consumed).
        Anything after the marker stays buffered for the next read."""
        while b"\r\n\r\n" not in self.buf:
            self._fill()
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        return head

    def read_line(self):
        while b"\r\n" not in self.buf:
            self._fill()
        line, _, self.buf = self.buf.partition(b"\r\n")
        return line

    def read_exact(self, n):
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_chunked(self):
        """Dechunk a transfer-encoded body. Stops exactly after the 0-chunk
        and its trailing CRLF — the bytes AFTER that stay in the buffer, i.e.
        they become the next request on this connection (the smuggled one)."""
        body = b""
        while True:
            size = int(self.read_line().split(b";")[0], 16)
            if size == 0:
                self.read_exact(2)          # trailing CRLF after the 0 chunk
                break
            body += self.read_exact(size)
            self.read_exact(2)              # chunk-data CRLF
        return body

    # ── convenience ──────────────────────────────────────────────────────
    def sendall(self, data):
        self.sock.sendall(data)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def parse_head(head: bytes):
    """Return (start_line, {lowercased-header: value}) from raw head bytes."""
    lines = head.decode("latin-1").split("\r\n")
    start = lines[0]
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            headers[k.strip().lower()] = v.strip()
    return start, headers


def read_body(conn, headers):
    """Frame the body the way THIS server does:
      • if `Transfer-Encoding: chunked` → dechunk (back-end behaviour)
      • else if `Content-Length`       → read exactly CL bytes
      • else                            → no body
    """
    te = headers.get("transfer-encoding", "")
    if "chunked" in te.lower():
        return conn.read_chunked()
    cl = headers.get("content-length")
    if cl:
        return conn.read_exact(int(cl))
    return b""