# 2FA bypass using a brute-force attack

## 1. Origin and objective

This standalone local lab recreates [PortSwigger's 2FA brute-force lab](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-bypass-using-a-brute-force-attack). The objective is to authenticate as Carlos with the known credentials `carlos:montoya`, then discover the four-digit MFA code. The key weakness is that the failed-attempt counter belongs to a disposable pre-authentication state. After two failures, logging in again creates a fresh state and resets the counter.

The local build uses the fixed MFA code `0427` for repeatability. The hosted Academy lab follows its own code delivery flow. No email client or exploit server is required; the intended attack uses Burp Intruder and a Session Handling Macro.

## 2. Build and access

Run these commands from this lab's folder, the one containing its `docker-compose.yml`:

```powershell
docker compose up --build -d
```

Open [http://localhost:3215/login](http://localhost:3215/login). Seed credentials:

```text
Username: carlos
Password: montoya
Local MFA code: 0427
```

Stop only this lab from the same folder:

```powershell
docker compose down
```

The vulnerable source is [app/auth_labs.py](app/auth_labs.py); the safer reference is [../secure-reference/lab-02.py](../secure-reference/lab-02.py).

## 3. Source analysis and root cause

The following excerpts are from the actual local handlers in `app/auth_labs.py`. They trace the known credentials to creation of pre-authentication state, then the untrusted MFA input to the authentication sink.

```python
async def twofa_login(request):
    data = await request.post()                                      # [1]
    if data.get("username") != "carlos" or data.get("password") != "montoya":
        body = "<div class='error'>Invalid username or password</div>"
        return web.Response(
            text=layout("Log in", body),
            status=401,
            content_type="text/html",
        )

    preauth = token("preauth")                                      # [2]
    PREAUTH[preauth] = {
        "username": "carlos",
        "attempts": 0,
        "code": MFA_CODE,
    }
    response = web.HTTPFound("/login2")
    response.set_cookie("preauth", preauth, httponly=True, samesite="Lax")
    return response

async def login2(request):
    preauth = request.cookies.get("preauth", "")                   # [3]
    state = PREAUTH.get(preauth)
    if not state:
        return web.HTTPFound("/login")
    data = await request.post()
    submitted_code = data.get("mfa-code", "")                       # [4]

    if submitted_code == state["code"]:                             # [5]
        session = token("session")
        SESSIONS[session] = "carlos"
        PREAUTH.pop(preauth, None)
        response = web.HTTPFound("/my-account")
        response.set_cookie("session", session, httponly=True, samesite="Lax")
        response.del_cookie("preauth")
        return response

    state["attempts"] += 1                                          # [6]
    if state["attempts"] >= 2:
        PREAUTH.pop(preauth, None)                                   # [7]
        response = web.HTTPFound("/login")
        response.del_cookie("preauth")
        return response
```

1. The first factor is checked before the MFA flow begins. In the lab, Carlos's password is known.
2. Each successful first-factor login creates a new server-side pre-auth record with `attempts = 0`, then gives the browser its lookup cookie.
3. `/login2` identifies the in-progress authentication using the client-supplied `preauth` cookie.
4. `mfa-code` is untrusted form data. It is compared with the server-side code; it is not itself an authenticated session.
5. A match creates the authenticated `session` cookie and redirects to the account. This is the authentication sink.
6. A wrong guess increments the counter stored in this particular pre-auth record.
7. After the second failure, the record and cookie are deleted. Starting the first-factor login again creates a different record with a zero counter.

### Root cause

The limit is enforced, but its state is attached to a short-lived pre-authentication token that the ordinary login flow can replace. The server deletes that state after two wrong guesses and does not retain a failed-attempt count against Carlos's account or a durable MFA challenge. Since the attacker knows the password, they can repeatedly create new pre-auth states and continue trying codes. A Burp macro automates that reset; it does not bypass the code comparison itself.

The source-to-sink path is:

```text
Known first factor -> new preauth(attempts=0) -> attacker-supplied MFA code
 -> per-preauth counter -> delete state at 2 failures -> new login resets counter
 -> correct code -> authenticated session cookie -> /my-account
```

## 4. Reproduce carefully

### Step 1 — Confirm the first factor and the MFA challenge

Open `/login` and submit `carlos:montoya`. Confirm that the response redirects to `/login2` and sets a `preauth` cookie. This is a pre-authentication cookie, not the final session.

### Step 2 — Submit a wrong code and inspect the response

Send the following request with the `preauth` cookie from Step 1:

```http
POST /login2 HTTP/1.1
Host: localhost:3215
Content-Type: application/x-www-form-urlencoded
Cookie: preauth=<value-from-login>

mfa-code=1111
```

The first incorrect code returns the MFA form with `Incorrect security code` and retains the pre-authentication state.

### Step 3 — Confirm the two-attempt limit

Send another wrong code, such as `2222`, using the same cookie. The response redirects to `/login` and removes `preauth`. This confirms the per-state limit. Do not assume this means the account is durably locked; test whether a new login can create a new state.

### Step 4 — Verify that a new first-factor login resets the state

Log in again using `carlos:montoya`. The response issues a different `preauth` cookie. The new state starts at zero attempts, so the previous failures did not carry over. This is the condition that makes a complete code-space search possible.

### Step 5 — Configure the Burp Session Handling Macro

Create a macro in Burp that performs the first-factor flow in order:

1. `GET /login` to obtain the login page/session context if required by Burp.
2. `POST /login` with `username=carlos&password=montoya` to create a fresh pre-auth state.
3. `GET /login2` to reach the MFA step.

Create a Session Handling Rule scoped to the Intruder request and configure it to run this macro before each attack request. Confirm the rule replaces the old `preauth` cookie with the newly issued one. Exact menu wording varies by Burp version; the important behavior is a fresh first-factor login before each candidate.

### Step 6 — Run Intruder against the MFA parameter

Send the MFA submission to Intruder and mark only the code value as the payload position:

```http
POST /login2 HTTP/1.1
Host: localhost:3215
Content-Type: application/x-www-form-urlencoded
Cookie: preauth=<refreshed-by-macro>

mfa-code=§0000§
```

Select **Numbers** as the payload type and configure `0` through `9999`, increment `1`, with four minimum integer digits so leading zeroes are preserved. Use a single concurrent request to keep the macro/cookie sequence deterministic. A successful candidate produces a redirect to `/my-account` and a new `session` cookie. In this local build the value is `0427`.

The optional local helper [tests/bruteforce.py](tests/bruteforce.py) automates the same lab-only sequence. Install its separate dependency with `python -m pip install -r tests/requirements.txt`. It is not a replacement for understanding the Burp macro behavior.

### Step 7 — Verify the authenticated state

Replay the successful response with its `session` cookie or follow the redirect in the browser. `/my-account` should show Carlos and the solved banner. A redirect from `/login2` alone is not enough; verify that the cookie is the authenticated `session` cookie and the account page loads.

## 5. Fix and secure comparison

Keep the failed-attempt counter in durable server-side state keyed by account and challenge, and do not clear it when a new pre-auth token is issued. A simplified safe pattern is:

```python
if await rate_store.is_locked(account.id):
    return generic_locked_response()

if not constant_time_equal(submitted_code, challenge.code):
    attempts = await rate_store.record_failure(
        account.id, window_seconds=600
    )
    if attempts >= MAX_MFA_ATTEMPTS:
        await rate_store.lock(account.id)
    return generic_mfa_failure()

await challenge_store.mark_used(challenge.id)
return create_authenticated_session(account)
```

The counter must be independent of the cookie and survive creation of a new pre-auth state. Also expire challenges, invalidate them after successful use, apply account-level throttling/cooldowns, and avoid revealing whether the username, password, or MFA code was the failed factor. See the local safer example in [../secure-reference/lab-02.py](../secure-reference/lab-02.py); adapt storage and atomic rate limiting to the production stack.

## 6. Conclusion

The MFA code check is not bypassed. The vulnerability is that the two-attempt counter is scoped to disposable pre-auth state, so the known first factor can repeatedly mint a fresh counter. Bind throttling to durable account/challenge state, independent of client cookies.
