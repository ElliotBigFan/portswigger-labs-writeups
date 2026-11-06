# Exploiting NoSQL injection to extract data

## 1. Origin and objective

This lab follows [PortSwigger's NoSQL data extraction lab](https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-data). A username is inserted into a JavaScript-style MongoDB predicate. The response reveals whether a document matched, allowing the administrator password to be inferred with boolean conditions.

The local implementation models only the predicates used in this exercise. It does not run MongoDB or evaluate arbitrary JavaScript.

## 2. Build and access

Run from this lab directory:

```powershell
docker compose up --build -d
```

Open http://localhost:8601. Stop with docker compose down in the same directory. Seed credentials are wiener:peter; the administrator password is security.

## 3. Source analysis and root cause

In [app/app.py](app/app.py), the query parameter is read in `lookup()` and flows to `lookup_match()`. This excerpt shows the untrusted source and local predicate-evaluation sink. The lab is a constrained Python simulator, not a live MongoDB instance; it models vulnerable `$where` construction and a boolean oracle.

```python
async def lookup(request: web.Request) -> web.Response:
    raw = request.query.get("user", "")                            # [1]
    for user in USERS.values():
        if lookup_match(raw, user):                                  # [2]
            return page(
                f"<section class='card'><h2>User: {esc(user['username'])}</h2>"
                "<p>Role: registered user</p></section>"
            )                                                        # [3]
    return page("Could not find user")

def lookup_match(raw: str, user: dict) -> bool:
    name = user["username"]
    prefix = name + "' && "                                          # [4]
    if not raw.startswith(prefix):
        return raw == name
    condition = raw[len(prefix):].split(" || 'a'=='b", 1)[0]
    return expression_matches(condition, user)                       # [5]
```

1. The `user` query parameter comes from the request URL and is attacker-controlled.
2. The value reaches the matcher without a schema restricting it to a username.
3. The match/no-match response exposes the predicate result, even though the password is not rendered.
4. The simulator recognizes the quote-plus-boolean-predicate shape. In vulnerable MongoDB code, the corresponding mistake is concatenating input into a `$where` JavaScript expression.
5. The modeled evaluator checks password length or a chosen character. Each true/false response becomes a one-bit oracle.

These stages make the source-to-sink path explicit:

| Stage | Security role |
| --- | --- |
| Untrusted source | The user query parameter is controlled by the client. |
| Query construction | The value is placed into a MongoDB-style $where expression without safe binding. |
| Evaluation sink | A condition over the password determines whether the user document matches. |
| Oracle | User: administrator versus Could not find user reveals a boolean result. |
| Impact | The recovered password is accepted by /login. |

A quote can terminate the intended username literal. The injected && adds a condition that reads a secret property. The trailing false comparison controls the original expression. The password is not returned directly; match/no-match leaks one bit per probe.

```mermaid
flowchart LR
    A["user query parameter"] --> B["Constructed $where predicate"]
    B --> C["Predicate evaluation"]
    C --> D{"Password condition true?"}
    D -->|Yes| E["Administrator record returned"]
    D -->|No| F["No-match response"]
    E --> G["Infer password"]
    F --> G
    G --> H["Administrator login"]
```

## 4. Reproduce step by step

### Step 1 — Establish a normal response

Open /user/lookup?user=wiener or send it through Burp. The response identifies the user but does not return the password. Log in as wiener:peter first to mirror the official workflow. When placing the exploit in the URL, URL-encode spaces and plus signs (for example, space as %20 and + as %2B), or edit the decoded parameter in Burp and let it encode the request.

### Step 2 — Check whether input changes predicate syntax

Try the value wiener' by itself; the simulator reports a syntax error for an unbalanced quote. Then try the literal value wiener'+'. Acceptance of the concatenation form indicates the input affects expression syntax rather than being treated only as a username value.

### Step 3 — Test a boolean condition against administrator

Use this value for the user parameter:

```text
administrator' && this.password.length < 9 || 'a'=='b
```

This asks whether the administrator password is shorter than nine characters. The final false comparison avoids an unintended always-true tail. A response containing User: administrator means the condition is true. Change the threshold to find the length boundary.

### Step 4 — Infer characters

Test the first character:

```text
administrator' && this.password[0] == 's' || 'a'=='b
```

Indexes start at zero. Vary the index and candidate character, using the response difference as the oracle. The local seed password is security.

### Step 5 — Complete the objective

Submit username administrator and the recovered password to /login. Successful authentication marks the lab solved.

## 5. Safe implementation

Do not build a $where expression from request text. Parse the username as a string and issue an equality query:

```javascript
const username = usernameSchema.parse(req.query.user);
const user = await db.collection("users").findOne({ username });
```

Reject non-string values and avoid server-side JavaScript predicates. A generic error response reduces oracle quality but does not replace safe query construction.

## 6. Conclusion

The query parameter reaches executable predicate syntax, and the match/no-match response becomes a password oracle. Treat the username as query data, never as code.
