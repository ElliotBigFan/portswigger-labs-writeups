<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit;
}

$pdo = db();
$pdo->exec('DELETE FROM users');
$pdo->exec('DELETE FROM mailbox');
$pdo->exec('UPDATE lab_state SET solved = 0 WHERE id = 1');
seed_defaults($pdo);

init_session(false);
$_SESSION = ['csrf' => bin2hex(random_bytes(16))];
session_write_close();

http_response_code(200);
header('Content-Type: application/json; charset=utf-8');
header('X-Frame-Options: SAMEORIGIN');
echo json_encode(['status' => 'reset']);
