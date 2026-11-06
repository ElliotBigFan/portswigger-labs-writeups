# Blind SQL injection with time delays and information retrieval

## 1. Origin and objective

This white-box exercise follows the [PortSwigger lab](https://portswigger.net/web-security/sql-injection/blind/lab-time-delays-info-retrieval). The shop puts the `TrackingId` cookie into an analytics query. Query results and errors are hidden, while a conditional delay still affects the HTTP response time. Recover the administrator password and log in as `administrator` to solve the local lab.

The local database adapter recognizes the relevant PostgreSQL-style probes rather than running PostgreSQL. Its delay is **two seconds** so repeated tests are practical. This distinction matters when reading the source: the injection sink in this implementation is `truth_from_condition(query)`.

## 2. Build and open the lab

From this lab directory: 

```powershell
docker compose up --build -d
docker compose ps
```

Open `http://localhost:8501`. Stop this lab with `docker compose down` from the same directory.

## 3. Source analysis and root cause

### 3.1. Identify the source, transformation, and sink

| Stage | Source code | Security role |
| --- | --- | --- |
| Untrusted source | `request.cookies.get("TrackingId", "demo")` in [`app.py`](app/app.py) | A client can replace the cookie in Burp. |
| Decode and query construction | `unquote_plus(...)` and the SQL f-string | URL encoding is decoded, then the value is placed inside SQL syntax. |
| Dangerous sink | `truth_from_condition(query)` followed by `asyncio.sleep(2)` | The simulated query evaluates attacker conditions and creates a measurable delay. |
| Final authorization | `login()` | The inferred password grants access to the administrator account. |

The relevant source path is:

```python
tracking = unquote_plus(request.cookies.get("TrackingId", "demo"))
query = f"SELECT tracking_id FROM analytics WHERE tracking_id = '{tracking}'"
if MODE == "time" and "pg_sleep" in tracking:
    if truth_from_condition(query):
        await asyncio.sleep(2)
```

The trust boundary is crossed at the f-string. The cookie should be data in a single SQL parameter; here it becomes part of the statement. A quote can close the original string, a semicolon introduces a second statement, and `--` comments out the remainder. The local adapter then recognizes `CASE WHEN`, `LENGTH(password)`, and `SUBSTRING(password,...)` in the assembled query.

### 3.2. Why this is blind, yet still exploitable

`visit()` returns the same shop page for true and false conditions. It never renders the `users` table. However, the request awaits `asyncio.sleep(2)` only when the injected condition is true. This makes response time a one-bit oracle. Repeating one-bit tests reveals password length and characters.

```mermaid
flowchart TD
    A["Attacker-controlled TrackingId cookie"] --> B["unquote_plus"]
    B --> C["SQL f-string in visit"]
    C --> D["truth_from_condition(query)"]
    D -->|True| E["Two-second delay"]
    D -->|False| F["Immediate response"]
    E --> G["Infer password character"]
    F --> G
    G --> H["Log in as administrator"]
```

The root cause is the combination of untrusted SQL construction and synchronous execution. Hiding errors or query rows does not close the timing channel.

## 4. Reproduce the issue

### Step 1 — Establish a baseline

Open a product or the home page. In Burp Repeater, send a request with `Cookie: TrackingId=demo` several times and note the usual response time. This gives you a reference before trying delays.

### Step 2 — Compare true and false conditions

Set the cookie to:

```http
TrackingId=x'%3BSELECT+CASE+WHEN+(1=1)+THEN+pg_sleep(2)+ELSE+pg_sleep(0)+END--
```

`%3B` encodes the semicolon; `CASE WHEN` chooses a branch; `pg_sleep(2)` makes the true branch observable; `--` neutralizes the trailing original query. This request takes roughly two seconds. Change `1=1` to `1=2` and it returns promptly. The paired test rules out an ordinary slow page.

### Step 3 — Confirm the administrator row and password length

Test `username='administrator'` inside `CASE WHEN`. Then use:

```http
TrackingId=x'%3BSELECT+CASE+WHEN+(username='administrator'+AND+LENGTH(password)>10)+THEN+pg_sleep(2)+ELSE+pg_sleep(0)+END+FROM+users--
```

Change the threshold to determine the exact length. The lab password has 20 characters. The comparison `>N` is true until `N` reaches the length.

### Step 4 — Extract each character

```http
TrackingId=x'%3BSELECT+CASE+WHEN+(username='administrator'+AND+SUBSTRING(password,1,1)='c')+THEN+pg_sleep(2)+ELSE+pg_sleep(0)+END+FROM+users--
```

`SUBSTRING(...,1,1)` addresses the first character using a one-based index. Change the position and candidate. In Burp Intruder, use lowercase letters and digits as the candidate list; compare response times and keep requests sequential to reduce noise. The seeded local password is `c0ffee1234567890abcd`.

### Step 5 — Complete the objective

Open the login form and authenticate as `administrator` with the recovered password. The solved banner is set by `login()`, not by a successful timing probe.

## 5. Safe implementation

The vulnerable and safe versions differ at the database boundary:

```python
# Vulnerable: cookie text changes the SQL statement.
query = f"SELECT tracking_id FROM analytics WHERE tracking_id = '{tracking}'"
db.execute(query)

# Safe: the database treats the cookie as a value.
db.execute(
    "SELECT tracking_id FROM analytics WHERE tracking_id = %s",
    (tracking,),
)
```

The second form binds `tracking` as a parameter, so quote, semicolon, and comment characters cannot introduce SQL expressions. Run analytics with a database account that cannot read the `users` table, and avoid returning secret-dependent timing where possible. Those controls complement parameterization.

## 6. Conclusion

This lab shows why a normal response body does not imply safety. Untrusted cookie text reaches an executable query, and synchronous execution turns a conditional delay into a channel for extracting the administrator password.
