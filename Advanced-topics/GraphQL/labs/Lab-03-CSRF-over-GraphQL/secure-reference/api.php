<?php
// Secure reference: require JSON requests plus a session-bound CSRF token.
if ($_SERVER['CONTENT_TYPE'] !== 'application/json') {
    http_response_code(415);
    exit('JSON required');
}

if (!hash_equals(
    (string) ($_SESSION['csrf'] ?? ''),
    (string) ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '')
)) {
    http_response_code(403);
    exit('CSRF validation failed');
}
// Validate the authenticated user and update only that user's email.
