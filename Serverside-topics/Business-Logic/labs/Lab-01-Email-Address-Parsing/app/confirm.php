<?php
require __DIR__ . '/common.php';

$token = (string) ($_GET['token'] ?? '');
$users = read_json(DATA_FILE);
$activated = null;

foreach ($users as $name => &$user) {
    if (($user['token'] ?? '') === $token) {
        $user['active'] = true;
        unset($user['token']);
        $activated = $name;
        break;
    }
}

unset($user);
write_json(DATA_FILE, $users);
page_start('Confirm account');
?>
<section class="panel">
    <h1>Account confirmed</h1>

    <?php if ($activated): ?>
        <div class="notice success">
            Account <strong><?= e($activated) ?></strong> is active.
        </div>
        <p><a class="logic-btn" href="/login.php">Log in</a></p>
    <?php else: ?>
        <div class="notice error">Invalid or expired token.</div>
    <?php endif; ?>
</section>
<?php page_end(); ?>
