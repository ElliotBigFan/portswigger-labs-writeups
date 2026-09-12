<?php
// Secure reference: canonicalize once, then enforce the same representation for
// delivery, authorization, storage, and account provisioning.
function canonicalize_company_email(string $email): ?string {
    $email = trim($email);
    if (preg_match('/[\r\n\x00]/', $email)) return null;
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) return null;
    [$local, $domain] = explode('@', $email, 2);
    if (strtolower($domain) !== 'ginandjuice.shop') return null;
    return $local . '@ginandjuice.shop';
}

$canonical = canonicalize_company_email((string)($_POST['email'] ?? ''));
if ($canonical === null) { http_response_code(400); exit('Rejected email address'); }
// Use only $canonical below. Do not assign an elevated role from raw input.
