<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

$user = current_user();
if (!$user || $user['role'] !== 'admin') {
    http_response_code(403);
    page_start('Forbidden', $user);
    echo '<div class="notice err">Forbidden</div>';
    page_end();
    exit;
}

$target = $_GET['username'] ?? ($_POST['username'] ?? '');
if (is_string($target) && $target !== '') {
    $pdo = db();
    $stmt = $pdo->prepare('DELETE FROM users WHERE username = ?');
    $stmt->execute([$target]);
    if ($stmt->rowCount() > 0 && $target === 'carlos') {
        $pdo->exec('UPDATE lab_state SET solved = 1 WHERE id = 1');
    }
}

header('Location: /admin?msg=deleted');
exit;
