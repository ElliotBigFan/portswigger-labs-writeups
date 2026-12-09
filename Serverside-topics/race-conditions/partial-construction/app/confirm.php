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

if (!isset($_GET['token']) || $_GET['token'] === '') {
    json_error(400, 'Missing parameter: token');
}

$rawToken = $_GET['token'];

$jitterUs = confirm_jitter_us();
if ($jitterUs > 0) {
    usleep(random_int(1000, $jitterUs));
}

// PHP parses ?token[]= as [""]. Stripping empty items produces [],
// and in PHP's loose comparison (==), NULL == [] evaluates to true.
$normalized = is_array($rawToken)
    ? array_filter($rawToken, static fn ($v): bool => $v !== '')
    : $rawToken;

$pdo = db();
$stmt = $pdo->query('SELECT id, username, token FROM users WHERE confirmed = 0 ORDER BY id DESC');
foreach ($stmt->fetchAll() as $row) {
    // VULNERABLE: PHP loose comparison (==) matches uninitialized NULL token against []
    if ($normalized == $row['token']) {
        $upd = $pdo->prepare(
            'UPDATE users SET confirmed = 1, token = NULL WHERE id = ? AND confirmed = 0'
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

$display = is_array($rawToken) ? 'Array' : (string) $rawToken;
json_error(400, 'Incorrect token: ' . $display);
