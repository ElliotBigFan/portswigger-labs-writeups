<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

$user = current_user();
if (!$user) {
    header('Location: /login');
    exit;
}

page_start('My account', $user);
?>
<h1>My account</h1>
<p>Your username is: <strong><?= e((string) $user['username']) ?></strong></p>
<p>Your email is: <strong><?= e((string) $user['email']) ?></strong></p>
<p>Role: <code><?= e((string) $user['role']) ?></code></p>
<?php if ($user['role'] === 'admin'): ?>
  <p><a class="button" href="/admin">Open Admin panel</a></p>
<?php endif; ?>
<?php
page_end();
