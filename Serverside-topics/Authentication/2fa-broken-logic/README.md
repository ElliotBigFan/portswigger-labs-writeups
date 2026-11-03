# 2FA broken logic (PRACTITIONER)

White-box reimplementation of the PortSwigger Web Security Academy lab
["2FA broken logic"](https://portswigger.net/web-security/authentication/multi-factor-authentication/lab-2fa-broken-logic).

The lab's two-factor authentication is vulnerable because the `verify`
parameter in `POST /login2` — not the session — decides **whose** account
the MFA code is checked against. An attacker who logs in with their own
credentials can set `verify=carlos` so the server generates a 2FA code for
carlos, then brute-force the 4-digit code (10 000 possibilities) to access
carlos's account.

## Layout

```
2fa-broken-logic/
  server.py          # vulnerable server (port 6700)
  secure-server.py   # fixed variant (port 6701)
  Dockerfile
  docker-compose.yml
  tests/verify_2fa_broken_logic.py
  evidence/raw-verify-transcript.txt
```

## Run

```bash
docker compose up --build -d
py tests/verify_2fa_broken_logic.py   # RESULT: SOLVED
```

## Attack chain

1. `POST /login` with `wiener:peter` -> session cookie, stage-1 (pending 2FA).
2. `GET /login2?verify=carlos` -> server generates a temporary 2FA code
   for **carlos** (sent to carlos's inbox, visible at `GET /email?user=carlos`).
3. `POST /login2` with `verify=carlos` and brute-force `mfa-code` 0000-9999
   -> the vulnerable server checks the code against `verify` (carlos), not
   the session user (wiener) -> `302` on the correct code.
4. `GET /my-account` with the same session cookie -> carlos's account page.

## Why it's vulnerable (white-box)

In `server.py`, `do_POST /login2`:

```python
verify = post.get('verify', [''])[0]          # client-controlled!
expected = MFA_CODES.get(verify, ('', 0))[0]  # code for `verify`, not session user
if verify in USERS and mfa and mfa == expected:
    AUTHED[sid] = verify                       # grants access as `verify`
```

The session cookie (`sid`) only identifies the *session*, but authorization
is granted to `verify` — a separate, client-supplied parameter. The server
never checks that `verify == SESSIONS[sid]`.

## Fix

In `secure-server.py`, `POST /login2` derives the user **only** from the
session and ignores the `verify` parameter entirely:

```python
session_user = SESSIONS.get(sid)              # source of truth = session
if not session_user:
    redirect('/login')
expected = MFA_CODES.get(session_user, ('', 0))[0]
```

Additional hardening: rate-limit MFA attempts, use longer codes, expire
codes after one use, and never trust client-supplied identity parameters.
