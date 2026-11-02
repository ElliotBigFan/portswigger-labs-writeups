# Server-side pause-based request smuggling (EXPERT)

White-box reimplementation of the PortSwigger Web Security Academy lab
["Server-side pause-based request smuggling"](https://portswigger.net/web-security/request-smuggling/browser/server-side-pause-based).

The lab runs **real Apache HTTP Server 2.4.52** in Docker (`httpd:2.4.52`),
with a small Python CGI app (`htdocs/cgi-bin/app.py`) behind `mod_rewrite`.
Apache 2.4.52 has a pause-based CL.0 desync bug on endpoints that trigger a
server-level redirect (e.g. `GET /resources` -> 301 to `/resources/`):
if the client pauses >~30 s after sending the header block, Apache treats
the request as `Content-Length: 0` and parses whatever arrives next as a
brand-new request on the same keep-alive connection.

## Layout

```
pause-based-cl0/
  Dockerfile            # FROM httpd:2.4.52 + python3 (bullseye archived repos)
  docker-compose.yml    # apache-vuln on host port 6600
  conf/httpd.conf       # mod_cgi + mod_rewrite: everything -> /cgi-bin/app.py
                        # except /resources which hits mod_dir (301 redirect)
  htdocs/cgi-bin/app.py # the vulnerable web app (login, admin, delete user)
  htdocs/resources/     # static dir that triggers the 301 redirect
  tests/verify_pause_based_cl0.py
  evidence/raw-verify-transcript.txt
```

## Run

```bash
docker compose up --build -d
# app is on http://127.0.0.1:6600
py tests/verify_pause_based_cl0.py    # full attack chain, RESULT: SOLVED
```

## Attack chain

1. `GET /login` -> obtain a `session` cookie.
2. `GET /resources` -> `301` redirect to `/resources/` (this is the
   pause-based vector — Apache's mod_dir redirect path).
3. `GET /admin` from outside -> `403` (admin panel only for localhost).
4. **Pause-based CL.0 smuggle**: open one keep-alive connection, send
   `POST /resources HTTP/1.1` with `Content-Length` covering a smuggled
   `GET /admin/ HTTP/1.1` request in its body, then **pause 61 s** after
   the outer header block. Apache gives up waiting for the body (CL.0) and
   parses the smuggled `GET /admin/` (with `Host: localhost`) as a new
   request -> `200 Admin Panel` + CSRF token.
5. Repeat with a smuggled `POST /admin/delete/` body
   `csrf=<token>&username=carlos` -> carlos is deleted.
6. `GET /users` confirms carlos is gone.

The verify script models Turbo Intruder's `pauseMarker=['\r\n\r\n']` +
`pauseTime=61000` with a plain socket: send outer headers, `sleep(61)`,
send the smuggled request, read all responses.

## Why Apache 2.4.52

Apache 2.4.52 is the exact version named in the official lab. On the
`/resources` directory-redirect path, if no body bytes arrive within the
server timeout, `mod_dir`'s redirect handling closes the request as if
`Content-Length: 0` had been sent. Any bytes that arrive after the pause
are then parsed as the next request on the keep-alive connection — a
classic pause-based CL.0 desync.

## Fix

- Upgrade Apache to a patched version (>= 2.4.53 / current stable).
- In general: treat front-end and back-end as untrusted parsers of each
  other; disable keep-alive between proxy layers that disagree on
  Content-Length handling; reject requests where the declared
  `Content-Length` does not match the bytes actually received before the
  timeout.
