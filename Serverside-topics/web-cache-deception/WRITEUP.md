# Exploiting exact-match cache rules for web cache deception

## 1. Origin and objective

This local lab recreates PortSwigger Web Security Academy's [Exploiting exact-match cache rules for web cache deception](https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-exact-match-cache-rules) lab.

The objective is to demonstrate a **web cache deception** vulnerability caused by the origin server and the web cache interpreting the same URL differently. The origin treats the request as a dynamic `/my-account` request, while the cache normalizes it to the static `/robots.txt` path. Because the account response contains a CSRF token and is marked as public, an attacker can read the administrator's cached response without the administrator's cookie.

This is a white-box recreation for studying the source code and data flow. The vulnerable code is intentionally preserved; [`secure-reference.py`](secure-reference.py) contains safe defensive patterns for comparison.

## 2. Build and access the lab

Open a terminal in the directory containing `docker-compose.yml`:

```powershell
docker compose up --build -d
docker compose ps
```

Access the services at:

```text
Lab:            http://localhost:3210
Exploit server: http://localhost:8894
```

Training credentials:

```text
Username: wiener
Password: peter
```

Stop the lab with:

```powershell
docker compose down
```

The shop UI uses the images in [`shared/assets`](shared/assets). The lab header includes an **Exploit server** link that opens the local server in a new tab, matching the workflow of the original lab.

## 3. Source analysis and root cause

### 3.1. Identify the data-flow components

The request flow has four important components:

| Component | In the source | Role |
| --- | --- | --- |
| Untrusted input | `request.raw_path` | The attacker controls the path and query string sent to the server. |
| Cache parser | [`cache_normalize()`](app.py#L78) and [`cache_key()`](app.py#L88) | Decodes, removes part of a delimiter, normalizes dot-segments, and creates the cache key. |
| Origin routing | [`account()`](app.py#L298) and [`robots()`](app.py#L308) | Selects a handler using the raw path instead of the same canonical path used by the cache. |
| Dangerous sink | [`cache_store()`](app.py#L108) and the `Cache-Control` decision in [`account()`](app.py#L304) | Stores the complete dynamic response in a public cache and serves it to other requests. |

The vulnerability is not caused by a single line. It is caused by **two inconsistent processing pipelines**:

```text
raw URL
 ├─ origin pipeline: inspect raw path → account handler → response containing session data/CSRF
 └─ cache pipeline: decode + remove semicolon parameter + normalize ../ → key /robots.txt
```

### 3.2. Where does the untrusted input enter the source?

The untrusted input starts with the URL path controlled by the attacker. In this lab, the request is:

```http
GET /my-account;%2f%2e%2e%2frobots.txt?wcd2 HTTP/1.1
Host: localhost:3210
```

The application reads the path directly from the request in `raw_path()`:

```python
def raw_path(request):
    return request.raw_path.split("?", 1)[0]
```

This value is then processed by two different branches.

The first branch is origin routing:

```python
variant = raw_path(request).startswith("/my-account;")
```

The origin only checks for the `/my-account;` prefix. Therefore, the request is treated as an account variant. The account response is then generated from the current user:

```python
response = web.Response(
    text=layout("My account", account_html(user, variant)),
    content_type="text/html",
)
```

`account_html()` places session-bound data into the HTML, including a CSRF token:

```python
<input type='hidden' name='csrf' value='{html.escape(user['csrf'])}'>
```

If the victim is the administrator, this response contains the administrator's token. Although it is not a password, it is still sensitive data.

The second branch is cache-key generation. The same raw path is passed to:

```python
def cache_key(request):
    query = request.query_string
    return cache_normalize(raw_path(request)) + (("?" + query) if query else "")
```

### 3.3. How does the cache parser differ from the origin?

`cache_normalize()` performs three transformations that are dangerous when they are not synchronized with the origin:

```python
def cache_normalize(path):
    decoded = unquote(path).replace("\\", "/")
    parts = decoded.split("/")

    if len(parts) > 1 and ";" in parts[1]:
        parts[1] = parts[1].split(";", 1)[0]
        decoded = "/".join(parts)

    normalized = posixpath.normpath(decoded)
    return normalized if normalized.startswith("/") else "/" + normalized
```

For the main payload, the cache processes the path as follows:

1. `%2f` is decoded into `/`.
2. `%2e%2e` is decoded into `..`.
3. The semicolon in the first path segment is removed by the cache parser.
4. The path becomes equivalent to `/my-account/../robots.txt`.
5. `posixpath.normpath()` collapses the dot-segment to `/robots.txt`.
6. The `?wcd2` query string is preserved to create a separate test cache key: `/robots.txt?wcd2`.

The origin does not perform this same canonicalization. It still sees a raw path beginning with `/my-account;` and invokes the account handler. Consequently, **one request produces an account response but is cached under a name that resembles a static resource**.

### 3.4. Dangerous sink: a dynamic response is written to the public cache

After the account handler creates the response, the following code decides whether it can be cached:

```python
response.headers["Cache-Control"] = (
    "public" if variant else "private, no-store"
)
```

The `variant` flag is true whenever the raw path starts with `/my-account;`. This is a cache-policy and authorization mistake: the code treats the URL variant as public even though the body is still generated from the current session.

The middleware then checks the header and stores the entire response:

```python
def cacheable(response):
    return response.status == 200 and response.headers.get("Cache-Control") == "public"


def cache_store(request, response):
    if request.method != "GET" or not cacheable(response):
        return

    CACHE[cache_key(request)] = {
        "status": response.status,
        "headers": dict(response.headers),
        "body": (response.body or b"").decode("utf-8", "replace"),
        "stored_at": time.time(),
    }
```

This is the **dangerous sink**: `CACHE[...]` stores the full HTML body containing the CSRF token, while the key does not include the session cookie or user context. When a later request produces the same normalized key, the middleware returns the stored body:

```python
if entry:
    return serve_cached(entry)
```

Private data is therefore turned into public data. The CSRF token is still correctly checked by `change_email()`, but the token has been exposed through the cache, so an attacker can use it in a valid state-changing POST request.

### 3.5. Detailed root cause

The root cause consists of three related failures:

1. **Inconsistent URL parsing**: the origin routes using the raw path, while the cache decodes and normalizes the path according to different rules. The two components do not share one canonical representation.
2. **Over-broad cacheability decision**: seeing `/my-account;` is enough for the code to set `Cache-Control: public`, even though the response contains session-dependent data.
3. **Sensitive response stored without session isolation**: the cache stores the entire body using only the path/query key and does not isolate the entry by cookie or user context.

The presence of `;` or `..` alone does not fully explain the vulnerability. The impact occurs because the three failures connect: attacker-controlled URL → account response → cache entry named like `robots.txt` → request without the administrator's cookie reads the victim's body → leaked CSRF token is used to change state.

### 3.6. Attack data flow

```mermaid
flowchart TD
    A["Attacker-controlled path and query"] --> B["raw_path(request)"]
    B --> C["Origin check: startswith /my-account;"]
    C --> D["account handler uses current session"]
    D --> E["HTML contains administrator CSRF token"]
    B --> F["cache_key(request)"]
    F --> G["URL decode, remove semicolon parameter, normalize dot segments"]
    G --> H["Cache key becomes /robots.txt?wcd2"]
    E --> I["Cache-Control: public"]
    I --> J["cache_store saves complete response body"]
    H --> J
    J --> K["Later request without administrator cookie"]
    K --> L["Cache hit returns administrator HTML"]
    L --> M["Attacker extracts CSRF token"]
    M --> N["POST /my-account/change-email"]
    N --> O["Administrator email changes; lab solved"]
```

## 4. Step-by-step reproduction

### Step 1 — Identify the account endpoint and sensitive token

Log in to `http://localhost:3210` with `wiener:peter`, open **My account**, and intercept `GET /my-account` with Burp.

The response contains the account HTML and a hidden input:

```html
<input type="hidden" name="csrf" value="csrf-wiener">
```

The email-change form sends this token to a state-changing endpoint:

```http
POST /my-account/change-email HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Cookie: session=wiener

csrf=csrf-wiener&email=test@example.com
```

The purpose of this step is to identify the data that must be protected and the final state-changing sink. The cache has not been exploited yet.

### Step 2 — Confirm the exact-match cache rule

Send the following request in Burp Repeater:

```http
GET /robots.txt HTTP/1.1
Host: localhost:3210
```

The first response contains `X-Cache: miss`; sending the same request again returns `X-Cache: hit`. The following evidence shows that the cache has an exact-match entry for `robots.txt`:

![Robots request creates a cache miss](evidence/step-2-cache-miss.png)

![The same robots request is served from cache](evidence/step-2-cache-hit.png)

The purpose is to identify a static-looking resource name that the cache definitely stores. `robots.txt` is used as the destination cache key; it is not valuable because the file itself contains a secret.

### Step 3 — Confirm the delimiter discrepancy at the origin

Try the following request:

```http
GET /my-account;abc.js HTTP/1.1
Host: localhost:3210
Cookie: session=wiener
```

The response returns the account page with `Cache-Control: public`. This demonstrates that the origin treats a path with the `/my-account;` prefix as an account variant:

![Semicolon variant returns the account page as public](evidence/step-3-semicolon-public.png)

For comparison, send:

```http
GET /my-account/abc HTTP/1.1
Host: localhost:3210
Cookie: session=wiener
```

This path still returns the account page, but it has `Cache-Control: private, no-store` because it does not match `startswith("/my-account;")`:

![Normal account path remains private](evidence/step-3-normal-path-private.png)

The semicolon is tested because it creates a difference between the parsers: the origin keeps enough information to identify the account variant, while the cache parser can treat the suffix as a path parameter and remove it.

### Step 4 — Confirm dot-segment normalization in the cache

Try a path containing an encoded slash and a dot-segment:

```http
GET /aaa/..%2frobots.txt HTTP/1.1
Host: localhost:3210
```

The cache decodes `%2f` into `/` and then normalizes `/aaa/../robots.txt` to `/robots.txt`. This confirms that the cache performs URL canonicalization that is different from the raw path seen by the origin.

### Step 5 — Assemble the final payload and explain each component

The final payload is:

```text
/my-account;%2f%2e%2e%2frobots.txt?wcd2
```

The payload is assembled from the observations above rather than starting with a long unexplained string:

| Component | Why it is used | Result in the lab |
| --- | --- | --- |
| `/my-account` | Sends the origin into the account handler. | The response contains account HTML and a CSRF token. |
| `;` | Activates `raw_path().startswith("/my-account;")`. | The account response receives `Cache-Control: public`. |
| `%2f` | Represents `/` as an encoded slash. | After decoding, the cache sees a new path separator. |
| `%2e%2e` | Represents `..` as an encoded dot-segment. | The cache can collapse the path through canonicalization. |
| `/robots.txt` | Directs the normalized path to the resource covered by the cache rule. | The cache stores the entry as `/robots.txt?wcd2`. |
| `?wcd2` | Creates a new cache key during testing. | Old entries are avoided and miss/hit behavior is easier to observe. |

The payload's data flow is:

```text
/my-account;%2f%2e%2e%2frobots.txt?wcd2
        │
        ├─ origin: raw prefix /my-account; → account handler
        │           → response based on the victim's session
        │           → Cache-Control: public
        │
        └─ cache: decode → /my-account;/../robots.txt
                   remove ; parameter → /my-account/../robots.txt
                   normalize .. → /robots.txt
                   keep query → /robots.txt?wcd2
```

When the administrator visits this URL, the origin creates the administrator's account response, but the cache stores it under a key that resembles a static resource. The following evidence shows the payload reaching the account page and displaying the public-cache marker:

![Final web cache deception payload reaches the account page](evidence/step-5-final-payload.png)

### Step 6 — Confirm that the sensitive response is cached

After the victim has visited the payload, send the same request again without the administrator's cookie:

```http
GET /my-account;%2f%2e%2e%2frobots.txt?wcd2 HTTP/1.1
Host: localhost:3210
```

The response should contain `X-Cache: hit` and the account body. This proves that the cache is returning the stored response instead of generating a new response for the current session:

![Cached account response is returned with X-Cache hit](evidence/step-6-cached-response.png)

In this local environment, the illustrative token is `csrf-admin`. In a real application, the attacker would extract the token from the HTML and submit a valid POST request to the email-change endpoint.

### Step 7 — Use the Exploit server to complete the lab

Open `http://localhost:8894` or click **Exploit server ↗** in the lab header. The local server provides two controls that mirror the workflow of PortSwigger's exploit server:

1. **Store exploit** saves attacker-controlled HTML.
2. **Deliver exploit to victim** simulates the administrator visiting the target path.

The default form values are:

```text
Victim target path: /my-account;%2f%2e%2e%2frobots.txt?wcd2
New administrator email: attacker@example.com
```

![Exploit server target path and delivery form](evidence/step-7-exploit-form.png)

The simulator performs these steps:

1. GET the payload with the administrator session.
2. Receive the account response and extract the CSRF token.
3. POST to `/my-account/change-email` with the extracted token.
4. Update the administrator's email address.

A successful result displays `victim_get: 200`, `victim_post: 200`, and `solved: true`:

![Exploit server reports a successful delivery](evidence/step-7-delivery-result.png)

## 5. Fix and secure code

### 5.1. Remediation principles

The fix must address both policy and implementation:

1. Account responses and any session-dependent responses must use `private, no-store`.
2. Do not route using the raw path while the cache uses a different canonicalization policy.
3. Use one canonicalization policy before routing and before creating cache keys.
4. Reject ambiguous paths containing delimiters or encoded traversal instead of guessing the requester's intent.
5. If caching is required, do not store responses containing cookies, CSRF tokens, or user-specific HTML.
6. Continue validating CSRF tokens on state-changing endpoints. CSRF protection does not replace cache isolation.

### 5.2. Vulnerable code versus secure code

| Vulnerable code | Problem | Secure code |
| --- | --- | --- |
| `raw_path(request).startswith("/my-account;")` | Routes using the raw path without canonicalizing it consistently with the cache. | Canonicalize once and accept only the canonical `/my-account` path. |
| `Cache-Control: public` for the account variant | Treats session-dependent HTML as public. | Always use `private, no-store` for account responses. |
| `CACHE[cache_key(request)] = body` | Stores complete HTML containing a CSRF token under a path/query key. | Do not cache account responses; isolate static caching from session-aware handlers. |
| Cache removes delimiters and normalizes `..` independently. | The origin and cache assign different meanings to the same URL. | Use the same canonical path or reject ambiguous paths. |

The vulnerable implementation is in [`app.py`](app.py#L298), especially the public-cache decision at [`app.py`](app.py#L304) and the body-storage sink at [`app.py`](app.py#L108). The secure reference begins at [`secure-reference.py`](secure-reference.py#L6).


### 5.3. Why is the new code safer?

- `canonicalize_path()` runs before routing, so the origin no longer gives `/my-account;...` a private meaning while the cache gives it another meaning.
- `;` and `\\` are rejected instead of being removed by one layer and preserved by another.
- `safe_account_response()` always sets `private, no-store` for account HTML; its cacheability does not depend on whether the URL resembles a static file.
- The handler accepts only the exact canonical `/my-account` path, so the payload cannot turn the account route into a cacheable filename.
- The CSRF token is still validated on the POST request, but it is no longer leaked through a public cache.

The [`secure-reference.py`](secure-reference.py) file contains the corresponding defensive helpers for comparison with the vulnerable lab code. It is reference code and is intentionally not copied into the vulnerable webroot by Docker.

## 6. Conclusion

Web cache deception does not require the cache to read a real secret file. It only requires the cache and origin to parse or canonicalize the URL differently, allowing a dynamic response to be associated with the cache key of a static resource. If that response contains session data or a CSRF token, private data can become public and enable a state-changing action.
