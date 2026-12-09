# Partial construction race conditions (EXPERT)

White-box reimplementation of the PortSwigger Web Security Academy lab
[Partial construction race conditions](https://portswigger.net/web-security/race-conditions/lab-race-conditions-partial-construction)
(EXPERT), built with **PHP 8.2 (PHP-FPM) + Nginx HTTP/2 TLS + SQLite (WAL)**.

The application creates a user record and populates its email confirmation
token in two separate SQL statements. During that intermediate window, the user
row exists with `token = NULL`. Combined with PHP's bracket query parsing
(`?token[]=`), `array_filter()` yielding an empty array `[]`, and PHP's loose
equality (`[] == null` evaluates to `true`), a concurrent `POST /confirm?token[]=`
request confirms an unverified `@ginandjuice.shop` account, unlocking `/admin`
to delete user `carlos`.

## 1. TL;DR — run it

```bash
docker compose up --build -d
# vulnerable https://localhost:6930   hardened https://localhost:6931
```

Both containers run **Nginx (TLS + HTTP/2 `h2` + HTTP/1.1)** in front of
**PHP-FPM 8.2** (`pm.max_children = 120`) with a self-signed certificate and
`tmpfs`-backed SQLite WAL storage.

Run the end-to-end verification suite (with the containers up):

```bash
py tests/verify_partial_construction.py
```

Expected tail:

```text
22 passed, 0 failed
RESULT: SOLVED
```

The wire-level HTTP/2 transcript is saved to
[`evidence/raw-verify-transcript.txt`](evidence/raw-verify-transcript.txt).

## 2. Layout

```text
partial-construction/
  app/
    common.php                      # PDO SQLite (WAL), session/CSRF helpers, UI shell
    init_db.php                     # Startup schema & seed user (carlos)
    index.php
    register.php                    # Vulnerable: 2-step INSERT (token=NULL) -> usleep -> UPDATE
    confirm.php                     # Vulnerable: array_filter + loose comparison (==)
    login.php
    logout.php
    my-account.php
    admin.php
    delete.php
    mailbox.php                     # Local email client for non-@ginandjuice.shop domains
    reset.php                       # POST /reset helper
    resources/static/users.js       # renderRegisterForm() & confirmEmail()
  secure/
    register.php                    # Hardened: generates token before single atomic INSERT
    confirm.php                     # Hardened: strict is_string() + hash_equals()
  docker/
    nginx.conf.template             # TLS + http2 on + http2_max_concurrent_streams 1000
    php-fpm.conf                    # pm = dynamic, max_children = 120, start_servers = 40
    php.ini
    entrypoint.sh
  Dockerfile                        # php:8.2-fpm-alpine + nginx + openssl
  docker-compose.yml
  tests/verify_partial_construction.py
  evidence/raw-verify-transcript.txt
  README.md
  README.vi.md
```

## 3. Solving it step by step (Burp Suite / Turbo Intruder)

1. **Inspect client-side confirmation logic:**
   Visit `https://localhost:6930/register` through Burp Proxy and inspect
   `/resources/static/users.js`. `confirmEmail()` builds a `POST` form
   targeting `/confirm?` with the `token` query string.
2. **Test normal registration (optional):**
   Register an external email (for example `alice@example.org`) and open
   `/email`. Confirming via `/confirm?token=...` grants standard `user` access
   without `/admin`. Mail for `@ginandjuice.shop` is not visible in `/email`.
3. **Probe parameter parsing on `/confirm`:**
   Send `POST /confirm?token[]=` in Burp Repeater. The server responds with
   `400 Bad Request` and `"Incorrect token: Array"`.
4. **Synchronize requests with Turbo Intruder (`Engine.BURP2`):**
   Send `POST /register` to Turbo Intruder, parameterize `username` and `email`
   with `%s`, and run a single-packet script (`concurrentConnections=1`,
   `engine=Engine.BURP2`) that queues 1 `POST /register` together with 100
   `POST /confirm?token[]=` requests inside each `gate` using fresh
   `thuan1_{i}` names per round.
5. **Complete the objective:**
   Sort results by `Length` / `Status`. The winning `POST /confirm?token[]=`
   returns `200 OK` with `Account registration for user <name> is successful!`.
   Log in with that `@ginandjuice.shop` account, open `/admin`, and delete
   `carlos` to show `Congratulations, you solved the lab!`.

## 4. White-box root cause (`app/register.php` & `app/confirm.php`)

In `app/register.php`, the user row is committed with `token = NULL` before the
confirmation token is generated:

```php
// Step 1 (VULNERABLE): user record created with token = NULL
$stmt = $pdo->prepare(
    'INSERT INTO users (username, email, password, role, confirmed, token) '
    . 'VALUES (?, ?, ?, ?, 0, NULL)'
);
$stmt->execute([$data['username'], $data['email'], $data['password'], $data['role']]);

usleep(race_window_us());

// Step 2: generate verification token and update the row
$token = bin2hex(random_bytes(16));
$upd = $pdo->prepare('UPDATE users SET token = ? WHERE username = ? AND confirmed = 0');
$upd->execute([$token, $data['username']]);
```

Meanwhile, `app/confirm.php` filters empty array items and uses PHP loose equality (`==`):

```php
$normalized = is_array($rawToken)
    ? array_filter($rawToken, static fn ($v): bool => $v !== '')
    : $rawToken;

foreach ($stmt->fetchAll() as $row) {
    // [] == null evaluates to true in PHP
    if ($normalized == $row['token']) {
        ...
    }
}
```

Also note: `app/register.php` releases the PHP session lock (`read_and_close`)
before inserting, matching architectures where session storage does not
serialize concurrent requests sharing the same `phpsessionid`.

## 5. Remediation (`secure/register.php` & `secure/confirm.php`)

The hardened build (`https://localhost:6931`) removes both preconditions:

1. **Atomic object creation:** `secure/register.php` generates `$token` before
   `INSERT` and inserts all fields in a single statement, enforced by
   `token TEXT NOT NULL DEFAULT ''` in the schema.
2. **Strict type & constant-time check:** `secure/confirm.php` rejects any
   non-string or empty token (`if (!is_string($rawToken) || $rawToken === '')`)
   and verifies tokens with `hash_equals()`.

---

*White-box reimplementation for the [PortSwigger Labs write-ups](../../../README.md) collection.*
