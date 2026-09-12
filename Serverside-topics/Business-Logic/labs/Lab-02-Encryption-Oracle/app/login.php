<?php
require __DIR__ . '/common.php';

$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $users = read_users();
    $username = (string) ($_POST['username'] ?? '');
    $password = (string) ($_POST['password'] ?? '');

    if (!isset($users[$username]) || !hash_equals($users[$username]['password'], $password)) {
        $error = 'Invalid credentials.';
    } else {
        $_SESSION['username'] = $username;

        if (isset($_POST['stay'])) {
            setcookie(
                'stay-logged-in',
                encrypt_value($username . ':' . time()),
                [
                    'path' => '/',
                    'httponly' => false,
                ]
            );
        }

        header('Location: /');
        exit;
    }
}

page_start('Log in');
?>
<section class="panel">
    <h1>Log in</h1>
    <?php nav(); ?>

    <?php if ($error): ?>
        <div class="notice error"><?= e($error) ?></div>
    <?php endif; ?>

    <form method="post">
        <div class="field">
            <label for="username">Username</label>
            <input id="username" name="username" value="wiener" required>
        </div>
        <div class="field">
            <label for="password">Password</label>
            <input id="password" name="password" type="password" value="peter" required>
        </div>
        <label>
            <input type="checkbox" name="stay" checked>
            Stay logged in
        </label>
        <p><button class="logic-btn" type="submit">Log in</button></p>
    </form>
</section>
<?php page_end(); ?>
