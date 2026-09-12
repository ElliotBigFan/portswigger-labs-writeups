<?php
require __DIR__ . '/common.php';

$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $users = read_json(DATA_FILE);
    $username = (string) ($_POST['username'] ?? '');
    $password = (string) ($_POST['password'] ?? '');

    $valid_user = isset($users[$username])
        && $users[$username]['active']
        && hash_equals((string) $users[$username]['password'], $password);

    if (!$valid_user) {
        $error = 'Invalid credentials or inactive account.';
    } else {
        $_SESSION['username'] = $username;
        header('Location: /');
        exit;
    }
}
page_start('Log in');
?>
<section class="panel">
    <h1>Log in</h1>
    <?php header_links(); ?>

    <?php if ($error): ?>
        <div class="notice error"><?= e($error) ?></div>
    <?php endif; ?>

    <form method="post">
        <div class="field">
            <label for="username">Username</label>
            <input id="username" name="username" required>
        </div>
        <div class="field">
            <label for="password">Password</label>
            <input id="password" name="password" type="password" required>
        </div>
        <button class="logic-btn" type="submit">Log in</button>
    </form>
</section>
<?php page_end(); ?>
