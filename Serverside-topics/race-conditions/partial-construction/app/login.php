<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

init_session(false);
$csrf = (string) ($_SESSION['csrf'] ?? '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $uname = trim((string) ($_POST['username'] ?? ''));
    $pw = (string) ($_POST['password'] ?? '');
    if (isset($_POST['csrf']) && !hash_equals($csrf, (string) $_POST['csrf'])) {
        session_write_close();
        http_response_code(403);
        page_start('Login');
        echo '<div class="notice err">Invalid CSRF token.</div>';
        page_end();
        exit;
    }

    $stmt = db()->prepare('SELECT username, password, confirmed FROM users WHERE username = ?');
    $stmt->execute([$uname]);
    $row = $stmt->fetch();

    if (!$row || !hash_equals((string) $row['password'], $pw)) {
        session_write_close();
        http_response_code(401);
        page_start('Login');
        echo '<div class="notice err">Invalid username or password.</div><p><a href="/login">Back to login</a></p>';
        page_end();
        exit;
    }
    if ((int) $row['confirmed'] !== 1) {
        session_write_close();
        http_response_code(401);
        page_start('Login');
        echo '<div class="notice err">Account email has not been confirmed yet.</div>';
        page_end();
        exit;
    }

    $_SESSION['username'] = $row['username'];
    session_write_close();
    header('Location: /my-account');
    exit;
}

session_write_close();
$user = current_user();
page_start('Login', $user);
?>
<h1>Login</h1>
<form method="POST" action="/login">
  <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
  <label for="username">Username</label>
  <input id="username" name="username" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" required>
  <button class="button" type="submit">Log in</button>
</form>
<?php
page_end();
