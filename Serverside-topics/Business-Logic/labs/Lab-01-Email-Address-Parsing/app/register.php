<?php
require __DIR__ . '/common.php';

$error = null;
$message = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $email = trim((string) ($_POST['email'] ?? ''));
    $users = read_json(DATA_FILE);

    if ($username === '' || $password === '' || $email === '') {
        $error = 'All fields are required.';
    } elseif (isset($users[$username])) {
        $error = 'Username already exists.';
    } elseif (!str_contains(strtolower($email), '@' . TRUSTED_DOMAIN)) {
        $error = 'Email domain must be ' . TRUSTED_DOMAIN;
    } elseif (preg_match('/=\?(?:iso-8859-1|utf-8)\?q\?/i', $email)) {
        $error = 'Registration blocked for security reasons.';
    } else {
        $token = bin2hex(random_bytes(12));
        $users[$username] = [
            'username' => $username,
            'password' => $password,
            'email' => $email,
            'active' => false,
            'role' => trusted_registration($email) ? 'admin' : 'user',
            'token' => $token,
        ];
        write_json(DATA_FILE, $users);

        $mail = read_json(MAILBOX_FILE);
        $mail[] = [
            'to' => delivery_address($email),
            'username' => $username,
            'token' => $token,
            'raw_email' => $email,
        ];
        write_json(MAILBOX_FILE, $mail);

        $message = 'Registration accepted. Open the local Email client to activate your account.';
    }
}
page_start('Register');
?>
<section class="panel">
    <h1>Register</h1>
    <p class="muted">Registration is restricted to the company email domain.</p>
    <?php header_links(); ?>

    <?php if ($error): ?>
        <div class="notice error"><?= e($error) ?></div>
    <?php endif; ?>

    <?php if ($message): ?>
        <div class="notice success"><?= e($message) ?></div>
    <?php endif; ?>

    <form method="post">
        <div class="field">
            <label for="username">Username</label>
            <input id="username" name="username" required>
        </div>
        <div class="field">
            <label for="email">Email</label>
            <input id="email" name="email" type="text" required>
        </div>
        <div class="field">
            <label for="password">Password</label>
            <input id="password" name="password" type="password" required>
        </div>
        <button class="logic-btn" type="submit">Register</button>
    </form>
</section>
<?php page_end(); ?>
