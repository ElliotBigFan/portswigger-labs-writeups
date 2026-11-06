# Exploiting NoSQL operator injection to extract unknown fields

## 1. Origin and objective

This lab follows [PortSwigger's unknown-field extraction lab](https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-unknown-fields). The objective is to discover Carlos's password-reset token, reset his password, and log in as Carlos. This local implementation is a constrained simulator, not MongoDB.

## 2. Build and access

Run from this lab folder:

```powershell
docker compose up --build -d
```

Open http://localhost:8602. The email client is present, but Carlos's mailbox is not exposed. Stop with docker compose down.

## 3. Source analysis and root cause

In [app/app.py](app/app.py), `login()` parses client JSON and passes the supplied password to `field_matches()`. The excerpt shows the vulnerable type handling and the hidden-field predicate. This local implementation is a constrained simulator, not a MongoDB server.

```python
submitted = await request.json()                                  # [1]
name = submitted.get("username")
user = USERS.get(name) if isinstance(name, str) else None

if user is None or not field_matches(
    submitted.get("password"), user["password"]                   # [2]
):
    return page("<section>Invalid username or password</section>")

if MODE == "operator" and "$where" in submitted:                   # [3]
    if not expression_matches(str(submitted["$where"]), user):      # [4]
        return page("<section>Invalid username or password</section>")

if user["locked"]:
    return page("<section>Account locked</section>")               # [5]
```

```python
def field_matches(given: object, stored: str) -> bool:
    if isinstance(given, dict):
        if set(given) == {"$ne"}:                                   # [6]
            return stored != given["$ne"]
        if set(given) == {"$regex"}:
            return re.search(str(given["$regex"]), stored) is not None
        return False
    return given == stored
```

1. The JSON body is attacker-controlled, but the handler accepts its parsed shape as submitted.
2. A password field expected to be a scalar is passed to a matcher that accepts objects.
3. The optional `$where` key is also accepted from the client instead of being rejected by a strict schema.
4. The simulator evaluates the supplied predicate against the selected user document; in the lab, this models the unsafe operator/predicate behavior used to enumerate hidden fields.
5. The `Account locked` response is a different observable outcome, creating a boolean oracle for predicates that pass authentication matching.
6. A MongoDB-style `$ne` object changes the meaning of the password condition. The root cause is allowing client JSON to define query operators and predicate logic, not simply the presence of a particular payload string.

| Stage | What happens |
| --- | --- |
| Source | username, password and optional $where come from attacker-controlled JSON. |
| Query-shape injection | { "$ne": "invalid" } is accepted where a password string should be required. |
| Predicate sink | $where conditions inspect Object.keys(this) and candidate characters in hidden fields. |
| Oracle | Correct predicates reach Account locked; false predicates return Invalid username or password. |
| Impact | /forgot-password consumes the discovered token to change Carlos's password and unlock his account. |

No allowlisted input schema separates application data from query operators. The differential response discloses one bit about field names and values at a time.

```mermaid
flowchart LR
    A["Attacker JSON"] --> B["$ne matches password field"]
    B --> C["$where evaluated on Carlos document"]
    C --> D["Enumerate field name"]
    D --> E["Extract reset token"]
    E --> F["Password reset"]
    F --> G["Carlos login"]
```

## 4. Reproduce the lab

### Step 1 — Establish the baseline

POST a login for Carlos with an incorrect string password. The response is Invalid username or password.

### Step 2 — Confirm operator interpretation

Send:

```json
{"username":"carlos","password":{"$ne":"invalid"}}
```

The object means password is not equal to invalid. It matches the stored value, so the app returns Account locked. This confirms the username matched and the object was interpreted as an operator.

### Step 3 — Enumerate the hidden field name

Add a predicate:

```json
{"username":"carlos","password":{"$ne":"invalid"},"$where":"Object.keys(this)[4].match('^.{0}p.*')"}
```

The local object order is _id, username, password, email, passwordResetToken, locked. Index 4 is the candidate. Correct guesses keep the Account locked response; wrong guesses change it to invalid credentials. Repeat with character offsets and candidates until the field name is recovered.

### Step 4 — Extract the reset token

Test a character at a given offset:

```json
{"username":"carlos","password":{"$ne":"invalid"},"$where":"this.passwordResetToken.match('^.{0}K.*')"}
```

This asks whether the character at offset 0 is K. Change the offset and candidate until the token is recovered. The local seed token is K7mQ2pR8tV4xN6bA.

### Step 5 — Reset password and solve

Visit /forgot-password?passwordResetToken=K7mQ2pR8tV4xN6bA, set a new password, and log in as Carlos. The reset handler consumes the token, clears it, unlocks the account, and login marks the lab solved.

## 5. Safe implementation

Validate only the expected scalar input and build the query on the server:

```javascript
const input = loginSchema.parse(req.body);
const user = await users.findOne({ username: input.username });
if (!user || !verifyPassword(input.password, user.passwordHash)) {
  return genericLoginFailure();
}
```

Reject operator keys in authentication input and never expose $where. Use generic login errors, password hashes, and one-time expiring reset tokens.

## 6. Conclusion

Untrusted JSON alters query structure and creates a boolean oracle over hidden fields. The reset token turns disclosure into account takeover.
