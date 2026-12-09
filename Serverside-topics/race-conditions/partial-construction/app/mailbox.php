<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

$user = current_user();
$mails = db()->query('SELECT id, recipient, subject, body, created_at FROM mailbox ORDER BY id DESC LIMIT 50')->fetchAll();

page_start('Email client', $user);
?>
<h1>Local Email Client</h1>
<p>Shows confirmation messages for non-<code>@<?= e(TRUSTED_DOMAIN) ?></code> addresses.</p>
<?php if (!$mails): ?>
  <p>No emails delivered to external domains yet.</p>
<?php else: ?>
  <table>
    <tr><th>To</th><th>Subject</th><th>Body</th></tr>
    <?php foreach ($mails as $m): ?>
      <tr>
        <td><?= e((string) $m['recipient']) ?></td>
        <td><?= e((string) $m['subject']) ?></td>
        <td><?= (string) $m['body'] ?></td>
      </tr>
    <?php endforeach; ?>
  </table>
<?php endif; ?>
<?php
page_end();
