# Broken brute-force protection, multiple credentials per request

## 1. Origin and objective

This local lab follows the [PortSwigger Authentication lab](https://portswigger.net/web-security/authentication/password-based/lab-broken-brute-force-protection-multiple-credentials). The password parameter is expected to be one string, but the vulnerable endpoint also accepts an array and checks every element within one HTTP request. The objective is to log in as Carlos.

The local seed is carlos:michael. The password is fixed for repeatable practice. No email client or exploit server is required.

## 2. Build and access

Run from this lab folder:

```powershell
docker compose up --build -d
```

Open http://localhost:3214. Stop the lab from the same folder with:

```powershell
docker compose down
```

The vulnerable source is [app/auth_labs.py](app/auth_labs.py). The safe reference is [../secure-reference/lab-01.py](../secure-reference/lab-01.py).

## 3. Source analysis and root cause

The relevant code from multiple_login() is shown below. The notes refer to the numbered markers in the excerpt.

```python
data = await request.json()                                  # [1]
username = str(data.get("username", ""))
password = data.get("password")
user = USERS.get(username)

if isinstance(password, list):                               # [2]
    valid = any(                                               # [3]
        str(candidate) == user["password"]
        for candidate in password
    )
    if valid:
        session = token("session")                            # [4]
        SESSIONS[session] = username
        response = web.HTTPFound("/my-account")
        response.set_cookie("session", session, httponly=True)
        return response

now = time.time()                                             # [5]
attempts = [t for t in FAILED.get(username, [])
            if now - t < 10]
if len(attempts) >= 5:
    return json_response({"error": "Too many requests"}, 429)
FAILED[username] = attempts + [now]                          # [6]
```

### What each note shows

1. The JSON body is attacker-controlled. The code reads password without validating its type.
2. The array branch runs before the rate-limit block. A list avoids the request counter entirely.
3. any() checks every array element and succeeds if one candidate matches. One HTTP request can therefore perform many password comparisons.
4. A match creates an authenticated session and redirects to the account page. This is the authentication impact.
5. The limiter only executes for scalar passwords and tracks timestamps by username. Five scalar failures are recorded in the ten-second window.
6. The next scalar request is rejected with HTTP 429 because the check happens before appending the sixth attempt. The array branch never reaches either line.

The root cause is a mismatch between the API's input contract and its accounting: authentication accepts a batch of candidates, while brute-force protection counts requests rather than credential checks. The fix must reject arrays before authentication and count each permitted password attempt.

```mermaid
flowchart LR
    A["Attacker JSON password"] --> B["No type validation"]
    B --> C{"List or string?"}
    C -->|List| D["any() tests all candidates"]
    C -->|String| E["Request-level limiter"]
    D --> F["Password match"]
    F --> G["Authenticated session"]
    G --> H["/my-account"]
```

## 4. Reproduce carefully

### Step 1 — Capture the normal request

Submit the login form with username carlos and a wrong password. In Burp, confirm that the endpoint is POST /login, the content type is application/json, and password is a JSON string:

```http
POST /login HTTP/1.1
Host: localhost:3214
Content-Type: application/json

{"username":"carlos","password":"wrong-password"}
```

A normal failed attempt returns HTTP 401 with Invalid username or password.

### Step 2 — Observe the scalar rate limit

For a clean local counter, send POST /reset first. This endpoint is only a simulator utility, not part of the original Academy workflow. Then send five incorrect scalar-password requests within ten seconds. Each is counted and returns HTTP 401. Send a sixth incorrect scalar request: it returns HTTP 429 and Too many requests.

This confirms that the defense counts HTTP requests when password is a string.

### Step 3 — Check the password type

Send one incorrect candidate as a JSON array:

```http
POST /login HTTP/1.1
Host: localhost:3214
Content-Type: application/json

{"username":"carlos","password":["wrong-password"]}
```

The response is still HTTP 401 because the candidate is wrong. The key observation is that the array branch does not update FAILED or return 429, even after the scalar limiter has been reached. It runs before the limiter.

### Step 4 — Put several candidates into one request

Use an array with multiple wrong candidates. It remains one HTTP request and the handler compares each element using any(). To make the local demonstration deterministic, include the seeded password michael:

```http
POST /login HTTP/1.1
Host: localhost:3214
Content-Type: application/json

{"username":"carlos","password":["wrong-one","123456","password","michael","qwerty"]}
```

michael is the correct local candidate. The JSON parser creates a list; the array branch checks each value; any() becomes true at michael; the handler creates a session. Since the successful branch returns before the scalar limiter, the list is not charged as multiple attempts.

### Step 5 — Verify the authenticated result

Expect HTTP 302 with Location: /my-account and a session cookie. Request /my-account with that cookie. The page shows Carlos and the local solved banner.

## 5. Fix and comparison

Validate the type before the authentication logic, allow exactly one candidate per request, and apply limits to the account and source context. The safe reference demonstrates the essential controls:

```python
if not isinstance(password, str):
    return False, "Password must be a string"

# Apply the rate limit before checking this single candidate.
valid = hmac.compare_digest(password, user["password"])
if not valid:
    return False, "Invalid username or password"
```

Reject JSON arrays and objects rather than coercing them. If a batch API is genuinely required, count and rate-limit every candidate individually. Keep the rate-limit record independent from client-controlled session state, and return a generic authentication failure.

## 6. Conclusion

The bypass is caused by the array branch accepting many password candidates before the request-level limiter runs. Strict type validation and per-account attempt accounting close the gap between requests and actual password checks.
