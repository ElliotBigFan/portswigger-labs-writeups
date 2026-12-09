<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

$user = current_user();
if (!$user || $user['role'] !== 'admin') {
    http_response_code(403);
    page_start('Forbidden', $user);
    echo '<div class="notice err">Admin interface only available if logged in as an admin user.</div>';
    page_end();
    exit;
}

$rows = db()->query('SELECT username, email, role, confirmed FROM users ORDER BY id ASC')->fetchAll();

page_start('Admin panel', $user);
if (($_GET['msg'] ?? '') === 'deleted') {
    echo '<p>User deleted successfully!</p>';
}
echo '<h1>Users</h1>';
foreach ($rows as $row) {
    $uname = (string) $row['username'];
    echo '<p>' . e($uname) . ' - <a href="/admin/delete?username=' . rawurlencode($uname) . '">Delete</a></p>';
}
page_end();
