<?php
require __DIR__ . '/common.php';

$user = current_username();

if ($user === null) {
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode([
        'errors' => [
            ['message' => 'Authentication required'],
        ],
    ]);
    exit;
}

$contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
$isJsonRequest = str_starts_with($contentType, 'application/json');

if ($isJsonRequest) {
    $payload = json_decode(
        (string) file_get_contents('php://input'),
        true
    ) ?: [];
    $query = (string) ($payload['query'] ?? '');
    $vars = is_array($payload['variables'] ?? null)
        ? $payload['variables']
        : [];
} else {
    // Vulnerable behavior: the same mutation is also accepted as a simple
    // form-urlencoded request, which enables a cross-origin HTML form.
    $query = (string) ($_POST['query'] ?? '');
    $vars = json_decode(
        (string) ($_POST['variables'] ?? '{}'),
        true
    ) ?: [];
}
$email = (string) ($vars['input']['email'] ?? '');

if (
    $query === ''
    || !str_contains($query, 'changeEmail')
    || !filter_var($email, FILTER_VALIDATE_EMAIL)
) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode([
        'errors' => [
            ['message' => 'Invalid mutation'],
        ],
    ]);
    exit;
}

$all = users();
$all[$user]['email'] = $email;
save_users($all);

if (!$isJsonRequest) {
    file_put_contents(SOLVED_FILE, 'solved');
}

header('Content-Type: application/json');
echo json_encode(
    [
        'data' => [
            'changeEmail' => [
                'email' => $email,
            ],
        ],
    ],
    JSON_PRETTY_PRINT
);
