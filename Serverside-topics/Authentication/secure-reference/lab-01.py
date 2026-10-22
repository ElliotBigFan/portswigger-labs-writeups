"""Reference logic for safely handling the Lab 1 login input.

This is intentionally a small reference, not a drop-in application. The key
property is that one HTTP request contains exactly one password candidate.
"""

import hmac
import time


def verify_password_and_rate_limit(username, password, request_key, users, attempts):
    if not isinstance(password, str):
        return False, "Password must be a string"

    now = time.time()
    recent = [
        timestamp
        for timestamp in attempts.get(request_key, [])
        if now - timestamp < 10
    ]
    if len(recent) >= 5:
        attempts[request_key] = recent
        return False, "Too many requests"

    attempts[request_key] = recent + [now]
    user = users.get(username)
    if not user:
        return False, "Invalid username or password"

    valid = hmac.compare_digest(password, user["password"])
    if not valid:
        return False, "Invalid username or password"

    return True, "Authenticated"
