<?php
require __DIR__ . '/common.php';

$raw = (string) file_get_contents('php://input');
$body = json_decode($raw, true);

if (!is_array($body)) {
    $body = $_POST;
}

$query = (string) ($body['query'] ?? '');
$variables = $body['variables'] ?? [];

if ($query === '') {
    gql_json(errors: [['message' => 'Query not present']]);
}

preg_match_all(
    '/(?:\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*)?login\s*\(\s*input\s*:\s*\{([^}]*)\}\s*\)\s*\{\s*token\s+success\s*\}/i',
    $query,
    $matches,
    PREG_SET_ORDER
);

if (!$matches) {
    $input = $variables['input'] ?? [];
    $username = (string) ($input['username'] ?? '');
    $password = (string) ($input['password'] ?? '');

    if (
        $username === ''
        && preg_match('/username\s*:\s*"([^"]+)"/i', $query, $match)
    ) {
        $username = $match[1];
    }

    if (
        $password === ''
        && preg_match('/password\s*:\s*"([^"]+)"/i', $query, $match)
    ) {
        $password = $match[1];
    }

    $now = time();
    $_SESSION['login_attempts'] = array_values(array_filter(
        $_SESSION['login_attempts'] ?? [],
        static fn (int $timestamp): bool => $timestamp > $now - 10
    ));

    if (count($_SESSION['login_attempts']) >= 5) {
        gql_json(errors: [['message' => 'Too many requests']]);
    }

    $_SESSION['login_attempts'][] = $now;
    $success = $username === 'carlos' && $password === 'michael';

    if ($success) {
        $_SESSION['username'] = 'carlos';
        file_put_contents(SOLVED_FILE, 'solved');
    }

    gql_json([
        'login' => [
            'token' => $success ? bin2hex(random_bytes(12)) : null,
            'success' => $success,
        ],
    ]);
}

$result = [];

foreach ($matches as $match) {
    $alias = $match[1] !== '' ? $match[1] : 'login';

    preg_match(
        '/password\s*:\s*"([^"]+)"/i',
        $match[2],
        $passwordMatch
    );
    preg_match(
        '/username\s*:\s*"([^"]+)"/i',
        $match[2],
        $usernameMatch
    );

    $password = (string) ($passwordMatch[1] ?? '');
    $username = (string) ($usernameMatch[1] ?? '');
    $ok = strtolower($username) === 'carlos' && $password === 'michael';

    $result[$alias] = [
        'token' => $ok ? bin2hex(random_bytes(12)) : null,
        'success' => $ok,
    ];
}

gql_json($result);
