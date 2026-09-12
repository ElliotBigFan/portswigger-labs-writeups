<?php
// Secure reference: use an opaque, random, server-side session identifier.
// The client never receives a reusable encryption/decryption interface.
session_start();
if (!isset($_SESSION['auth_user'])) {
    http_response_code(401);
    exit('Authentication required');
}
$user = (string) $_SESSION['auth_user'];
// Authorization is decided from server-side session state, not decrypted client input.
if ($user !== 'administrator') {
    http_response_code(403);
    exit('Forbidden');
}
