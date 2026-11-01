# Web cache poisoning via HTTP/2 request tunnelling (EXPERT)

White-box reimplementation of the PortSwigger Web Security Academy lab:
**"Web cache poisoning via HTTP/2 request tunnelling"**
https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling/lab-request-smuggling-h2-web-cache-poisoning-via-request-tunnelling

## Architecture

```
client --HTTP/2--> [frontend.py :6300] --HTTP/1.1--> [backend.py :6310]
client --HTTP/2--> [secure-frontend.py :6301] --HTTP/1.1--> [backend.py :6311]
```

The front-end terminates HTTP/2, caches GET/HEAD responses for paths not
starting with `/resources` (TTL 30 s, `Cache-Control: max-age=30`), and
downgrades each request to HTTP/1.1 on a **fresh** back-end connection per
request (so classic request smuggling does not work — only tunnelling).

## Vulnerability

`build_http1_request()` in `frontend.py` writes the `:path` pseudo-header
**verbatim** into the downgraded HTTP/1.1 request line:

```python
lines = [f'{method} {path} HTTP/1.1\r\n']
```

HTTP/2 permits arbitrary bytes (including `\r\n`) in `:path` (hpack does not
validate it, and the front-end config uses `validate_inbound_headers=False`).
By injecting `\r\n\r\n` into `:path`, the attacker terminates the first
request's header block early and smuggles a **second, fully controlled
HTTP/1.1 request** onto the same back-end connection — classic
**HTTP/2 request tunnelling**.

The front-end reads **all** bytes from the back-end (first response + any
tunnelled extra response), appends them to the body, and **caches the
combined result** under the outer request's path. If the tunnelled request
triggers a response whose body (or reflected header) contains attacker
content, that content is stored in the cache and served to every subsequent
victim requesting the same path within the TTL.

## Attack chain

1. **Prime the cache** — `GET /` → cached (clean home page, CL=165).
2. **Poison** — send `HEAD` with a crafted `:path`:

   ```
   :path = / HTTP/1.1\r\nHost: localhost\r\n\r\nGET /resources?x=<script>alert(1)</script>AAA… HTTP/1.1\r\nFoo: bar
   ```

   The downgraded request line becomes:

   ```
   HEAD / HTTP/1.1
   Host: localhost

   GET /resources?x=<script>alert(1)</script>AAA… HTTP/1.1
   Foo: bar
   ```

   The back-end processes `HEAD /` (200, CL=165, no body) and then the
   tunnelled `GET /resources?x=<script>…` which returns a **302** with the
   query reflected unencoded in the `Location` header. The front-end
   appends the tunnelled 302 response to the HEAD body and caches the
   combined 755-byte blob under `/`.
3. **Victim** — any `GET /` within 30 s gets `x-cache: HIT` and the poisoned
   body containing `<script>alert(1)</script>` → the browser executes it
   because the response is served as `text/html`.

The padding (`AAA…`) ensures the tunnelled response is larger than the
outer HEAD's Content-Length so the front-end does not stop reading early.

## Run

```bash
docker compose up --build
# vulnerable FE on :6300, secure FE on :6301
cd tests && python3 verify_h2_tunnel_cache.py
```

Expected: `RESULT: SOLVED (13 passed, 0 failed)`.

## Fix (secure-frontend.py)

Strip `\r` and `\n` from `:path` and all header names before downgrading:

```python
def sanitize(s):
    return s.replace('\r', '').replace('\n', '')
```

Additionally, a production cache should never store a response whose body
was augmented by tunnelled extra bytes — validate that exactly one HTTP
response was received per downgraded request.
