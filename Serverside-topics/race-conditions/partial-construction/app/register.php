<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    init_session(true);
    $csrf = (string) ($_SESSION['csrf'] ?? '');
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    $data = validate_registration_post($csrf);
    if (isset($data['error'])) {
        http_response_code(400);
        page_start('Error');
        echo '<div class="notice err">' . e($data['error']) . '</div>';
        page_end();
        exit;
    }

    $preUs = pre_insert_us();
    if ($preUs > 0) {
        usleep(random_int(0, $preUs));
    }

    $pdo = db();
    try {
        // Step 1 (VULNERABLE): user record created with token = NULL
        $stmt = $pdo->prepare(
            'INSERT INTO users (username, email, password, role, confirmed, token) '
            . 'VALUES (?, ?, ?, ?, 0, NULL)'
        );
        $stmt->execute([
            $data['username'],
            $data['email'],
            $data['password'],
            $data['role'],
        ]);
    } catch (PDOException $ex) {
        http_response_code(400);
        page_start('Error');
        echo '<div class="notice err">Username or email already exists.</div>';
        page_end();
        exit;
    }

    // Intermediate work before setting confirmation token creates the race window
    usleep(race_window_us());

    // Step 2: generate verification token and update the row
    $token = bin2hex(random_bytes(16));
    $upd = $pdo->prepare(
        'UPDATE users SET token = ? WHERE username = ? AND confirmed = 0'
    );
    $upd->execute([$token, $data['username']]);

    deliver_external_mail($pdo, $data['username'], $data['email'], $data['role'], $token);

    page_start('Register');
    ?>
    <h1>Registration submitted</h1>
    <p>Please check your email to confirm your registration.</p>
    <?php
    page_end();
    exit;
}

init_session(false);
$csrf = (string) ($_SESSION['csrf'] ?? '');
session_write_close();
$user = current_user();
page_start('Register', $user);
?>
<h1>Register</h1>
<div id="register-container" data-csrf="<?= e($csrf) ?>"></div>
<script src="/resources/static/users.js"></script>
<script>renderRegisterForm("<?= e($csrf) ?>");</script>
<?php
page_end();
