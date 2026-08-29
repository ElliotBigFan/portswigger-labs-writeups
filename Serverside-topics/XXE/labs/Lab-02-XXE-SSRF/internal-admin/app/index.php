<?php
$stateFile = __DIR__ . '/users.json';
$users = json_decode((string) file_get_contents($stateFile), true, 512, JSON_THROW_ON_ERROR);
$path = rtrim((string) parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH), '/') ?: '/';

header('Content-Type: text/plain; charset=utf-8');

if ($path === '/admin') {
    echo "Internal administration panel\n";
    echo "Users: " . implode(', ', array_column($users, 'username')) . "\n";
    echo "Delete endpoint: /admin/delete?username=carlos\n";
    exit;
}

if ($path === '/admin/delete') {
    $username = $_GET['username'] ?? '';
    $before = count($users);
    $users = array_values(array_filter($users, static fn(array $user): bool => $user['username'] !== $username));
    file_put_contents($stateFile, json_encode($users, JSON_PRETTY_PRINT));

    echo $before !== count($users)
        ? "User {$username} deleted\n"
        : "User {$username} was not found\n";
    exit;
}

http_response_code(404);
echo "Not found\n";
