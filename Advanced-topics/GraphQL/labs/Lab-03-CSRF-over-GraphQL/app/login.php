<?php
require __DIR__ . '/common.php';

$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = (string) ($_POST['username'] ?? '');
    $password = (string) ($_POST['password'] ?? '');
    $all = users();

    if (
        isset($all[$username])
        && hash_equals($all[$username]['password'], $password)
    ) {
        $_SESSION['username'] = $username;
        setcookie(
            'lab_session',
            'browser-session',
            [
                'path' => '/',
                'httponly' => false,
            ]
        );
        header('Location: /account.php');
        exit;
    }

    $error = 'Invalid credentials.';
}

page_start('Log in');
?>
<section class="gql-card">
    <h1>Log in</h1>
    <?php nav(); ?>

    <?php if ($error): ?>
        <div class="gql-notice gql-error"><?= e($error) ?></div>
    <?php endif; ?>

    <form method="post">
        <div class="gql-field">
            <label for="username">Username</label>
            <input id="username" name="username" value="wiener" required>
        </div>
        <div class="gql-field">
            <label for="password">Password</label>
            <input
                id="password"
                name="password"
                type="password"
                value="peter"
                required
            >
        </div>
        <button class="gql-button" type="submit">Log in</button>
    </form>
</section>
<?php page_end(); ?>
