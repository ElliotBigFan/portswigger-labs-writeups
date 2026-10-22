"""Reference controls for a safe MFA verification flow.

The counter belongs to the account/challenge, not only to a replaceable
pre-authentication cookie. A failed attempt therefore cannot reset the limit
by starting a new login transaction.
"""

import hmac
import time


MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 60


def verify_mfa(account_state, submitted_code, expected_code):
    now = time.time()

    if account_state.get("locked_until", 0) > now:
        return False, "Temporarily locked"

    if not isinstance(submitted_code, str) or len(submitted_code) != 4:
        return False, "Invalid code"

    if hmac.compare_digest(submitted_code, expected_code):
        account_state["attempts"] = 0
        return True, "Authenticated"

    account_state["attempts"] = account_state.get("attempts", 0) + 1
    if account_state["attempts"] >= MAX_ATTEMPTS:
        account_state["locked_until"] = now + LOCKOUT_SECONDS
        return False, "Temporarily locked"

    return False, "Invalid code"
