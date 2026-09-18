<?php
// Secure reference: rate-limit login attempts by account and by request cost.
// Reject alias-heavy mutations, enforce a query depth/complexity budget, and
// keep authentication failure responses uniform.
if ($operationContainsManyLoginFields || $queryCost > 20) {
    http_response_code(429);
    exit('Too many requests');
}
// Also use account-based throttling and MFA/lockout controls. Do not count one
// GraphQL document as one login attempt when it contains many aliases.
