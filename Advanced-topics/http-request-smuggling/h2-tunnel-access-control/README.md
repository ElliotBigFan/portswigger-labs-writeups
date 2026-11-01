# Bypassing access controls via HTTP/2 request tunnelling (EXPERT)

White-box reimplementation of the PortSwigger Web Security Academy lab:
**"Bypassing access controls via HTTP/2 request tunnelling"**
https://portswigger.net/web-security/request-smuggling/advanced/bypassing-access-controls-via-http2-tunnelling

## Architecture

```
client --HTTP/2--> [frontend.py :6000] --HTTP/1.1--> [backend.py :6010]
client --HTTP/2--> [secure-frontend.py :6001] --HTTP/1.1--> [backend.py :6011]
```

The front-end terminates HTTP/2 and downgrades each request to HTTP/1.1 on a
**shared** back-end connection. It appends auth headers (`X-SSL-VERIFIED`,
`X-SSL-CLIENT-CN`, `X-FRONTEND-KEY`) to every downgraded request.

## Vulnerability

`build_http1_request()` in `frontend.py` writes header names **verbatim** into
the downgraded HTTP/1.1 request line block:

```python
for h in headers:
    name, value = h[0], h[1]
    lines.append(f'{name}: {value}\r\n')
```

Because HTTP/2 allows arbitrary bytes (including `\r\n`) in header **names**
(hpack does not validate), an attacker can inject `\r\n` into a header name to
split the downgraded request — classic **CRLF injection** leading to
**HTTP/1.1 request tunnelling**: a second, fully attacker-controlled HTTP/1.1
request is smuggled onto the same back-end connection after the first one.

The back-end trusts `X-SSL-VERIFIED` / `X-SSL-CLIENT-CN` / `X-FRONTEND-KEY`
headers to decide admin access. Normally the front-end overwrites these, but a
tunnelled request carries its **own forged copies** that the back-end sees first.

## Attack chain

1. **Detect** — inject `\r\n` in a header name, observe it passes through.
2. **Leak** — inject a fake `Content-Length` larger than the real body so the
   back-end reads the front-end's appended auth headers as part of the request
   body; they are reflected in the search results.
3. **Tunnel** — inject `\r\n\r\n` in a header name to terminate the first
   request's headers early, then place a full second request
   (`GET /admin HTTP/1.1` with forged `X-SSL-VERIFIED: 1`,
   `X-SSL-CLIENT-CN: administrator`, `X-FRONTEND-KEY: <leaked>`) right after.
   Use `HEAD /login` as the first request so the back-end does not wait for a
   body. The `: value` suffix of the evil header lands on a dummy header
   (`X-Dummy:`) so it does not corrupt `X-FRONTEND-KEY`.
4. **Escalate** — tunnel `GET /admin/delete?username=carlos` the same way.

## Run

```bash
docker compose up --build
# vulnerable FE on :6000, secure FE on :6001
cd tests && python3 verify_h2_tunnel.py
```

Expected: `RESULT: SOLVED (12 passed, 0 failed)`.

## Fix (secure-frontend.py)

Strip `\r` and `\n` from header names and `:path` before downgrading:

```python
name = name.replace('\r', '').replace('\n', '')
```

The back-end should also only trust the **last** occurrence of proxy-appended
headers, never attacker-supplied duplicates.
