<?php
header('Content-Type: text/plain; charset=utf-8');
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$usersPath = '/var/www/html/users.json';
$users = json_decode((string) file_get_contents($usersPath), true);
if (!is_array($users)) $users = [];

if ($path === '/admin') {
    echo "Internal administration panel\n";
    foreach ($users as $user) echo $user['username'] . "\n";
    exit;
}

if ($path === '/admin/delete') {
    $username = (string) ($_GET['username'] ?? '');
    $before = count($users);
    $users = array_values(array_filter($users, static fn(array $user): bool => $user['username'] !== $username));
    file_put_contents($usersPath, json_encode($users, JSON_PRETTY_PRINT), LOCK_EX);
    echo count($users) < $before ? "Deleted user: {$username}" : "User not found: {$username}";
    exit;
}

http_response_code(404);
echo 'Not found';
