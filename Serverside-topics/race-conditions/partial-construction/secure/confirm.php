<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

ensure_cookie_on_confirm();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    $user = current_user();
    page_start('Confirm', $user);
    ?>
    <h1>Confirm your account</h1>
    <p>Click the button below to confirm your registration.</p>
    <div class="confirmation"></div>
    <script src="/resources/static/users.js"></script>
    <script>confirmEmail();</script>
    <?php
    page_end();
    exit;
}

if (!isset($_GET['token'])) {
    json_error(400, 'Missing parameter: token');
}

$rawToken = $_GET['token'];
// Hardened: reject non-string / array tokens and empty strings strictly
if (!is_string($rawToken) || $rawToken === '') {
    json_error(400, 'Invalid token');
}

$pdo = db();
$stmt = $pdo->query("SELECT id, username, token FROM users WHERE confirmed = 0 AND token != ''");
foreach ($stmt->fetchAll() as $row) {
    if (hash_equals((string) $row['token'], $rawToken)) {
        $upd = $pdo->prepare(
            "UPDATE users SET confirmed = 1, token = '' WHERE id = ? AND confirmed = 0"
        );
        $upd->execute([$row['id']]);
        if ($upd->rowCount() === 1) {
            page_start('Confirm');
            echo "<p>\n    Account registration for user " . e((string) $row['username']) . " is successful!\n</p>\n";
            page_end();
            exit;
        }
    }
}

json_error(400, 'Invalid token');
