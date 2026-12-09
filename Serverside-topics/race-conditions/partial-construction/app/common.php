<?php
declare(strict_types=1);

const TRUSTED_DOMAIN = 'ginandjuice.shop';
const DB_FILE = '/var/www/data/lab.db';

function race_window_us(): int
{
    $raw = getenv('RACE_WINDOW_MS');
    $ms = (float) ($raw !== false ? $raw : '40');
    return max(0, (int) round($ms * 1000));
}

function pre_insert_us(): int
{
    $raw = getenv('PRE_INSERT_MS');
    $ms = (float) ($raw !== false ? $raw : '0');
    return max(0, (int) round($ms * 1000));
}

function confirm_jitter_us(): int
{
    $raw = getenv('CONFIRM_JITTER_MS');
    $ms = (float) ($raw !== false ? $raw : '20');
    return max(0, (int) round($ms * 1000));
}

function is_secure_mode(): bool
{
    return getenv('SECURE_MODE') === '1';
}

function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $pdo = new PDO('sqlite:' . DB_FILE, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_TIMEOUT => 15,
    ]);
    $pdo->exec('PRAGMA busy_timeout = 15000;');
    $pdo->exec('PRAGMA synchronous = OFF;');
    return $pdo;
}

function init_db_schema(PDO $pdo, bool $secure): void
{
    $pdo->exec('PRAGMA journal_mode = WAL;');
    $pdo->exec('PRAGMA synchronous = OFF;');

    $tokenCol = $secure ? "token TEXT NOT NULL DEFAULT ''" : 'token TEXT';
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            confirmed INTEGER NOT NULL DEFAULT 0,
            {$tokenCol}
        );
        CREATE TABLE IF NOT EXISTS mailbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS lab_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            solved INTEGER NOT NULL DEFAULT 0
        );
    ");

    seed_defaults($pdo);
}

function seed_defaults(PDO $pdo): void
{
    $stmt = $pdo->prepare(
        "INSERT OR IGNORE INTO users (username, email, password, role, confirmed, token) "
        . "VALUES ('carlos', 'carlos@ginandjuice.shop', ?, 'user', 1, ?)"
    );
    $stmt->execute([bin2hex(random_bytes(16)), bin2hex(random_bytes(16))]);
    $pdo->exec('INSERT OR IGNORE INTO lab_state (id, solved) VALUES (1, 0);');
}

function init_session(bool $readOnly = false): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    session_name('phpsessionid');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'None',
    ]);
    $opts = [];
    if ($readOnly && !empty($_COOKIE['phpsessionid'])) {
        $opts['read_and_close'] = true;
    }
    session_start($opts);
    if (!$readOnly && empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(16));
    }
}

function ensure_cookie_on_confirm(): void
{
    if (empty($_COOKIE['phpsessionid'])) {
        init_session(false);
        session_write_close();
    }
}

function e(string $val): string
{
    return htmlspecialchars($val, ENT_QUOTES, 'UTF-8');
}

function current_user(): ?array
{
    if (empty($_COOKIE['phpsessionid'])) {
        return null;
    }
    init_session(true);
    $uname = $_SESSION['username'] ?? null;
    if (!is_string($uname) || $uname === '') {
        return null;
    }
    $stmt = db()->prepare('SELECT id, username, email, role, confirmed FROM users WHERE username = ?');
    $stmt->execute([$uname]);
    $row = $stmt->fetch();
    return $row ?: null;
}

function lab_solved(): bool
{
    $row = db()->query('SELECT solved FROM lab_state WHERE id = 1')->fetch();
    return (bool) ($row && (int) $row['solved'] === 1);
}

function json_error(int $status, string $message): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Frame-Options: SAMEORIGIN');
    echo json_encode($message);
    exit;
}

function validate_registration_post(string $sessionCsrf): ?array
{
    $csrf = (string) ($_POST['csrf'] ?? '');
    $username = trim((string) ($_POST['username'] ?? ''));
    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if ($csrf === '' || $sessionCsrf === '' || !hash_equals($sessionCsrf, $csrf)) {
        return ['error' => 'Invalid CSRF token.'];
    }
    if ($username === '' || $email === '' || $password === '' || !str_contains($email, '@')) {
        return ['error' => 'Invalid registration details.'];
    }

    $role = str_ends_with(strtolower($email), '@' . TRUSTED_DOMAIN) ? 'admin' : 'user';
    return [
        'username' => $username,
        'email' => $email,
        'password' => $password,
        'role' => $role,
    ];
}

function deliver_external_mail(PDO $pdo, string $username, string $email, string $role, string $token): void
{
    if ($role === 'admin') {
        return;
    }
    $link = '/confirm?token=' . $token;
    $body = '<p>Hello ' . e($username) . ',</p>'
        . '<p>Please <a href="' . e($link) . '">confirm your email</a> (' . e($link) . ').</p>';

    $stmt = $pdo->prepare(
        'INSERT INTO mailbox (recipient, subject, body, created_at) VALUES (?, ?, ?, ?)'
    );
    $stmt->execute([$email, 'Confirm your registration', $body, gmdate('Y-m-d H:i:s')]);
}

function page_start(string $title, ?array $user = null): void
{
    header('Content-Type: text/html; charset=utf-8');
    header('X-Frame-Options: SAMEORIGIN');
    $solved = lab_solved();
    $badgeClass = $solved ? 'badge' : 'badge not-solved';
    $badgeText = $solved ? 'Solved' : 'Not solved';
    ?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title><?= e($title) ?> - Partial construction race conditions</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #f7f9fc; color: #222; }
    .academy-header { background: #fff; border-bottom: 1px solid #e1e5eb; padding: 14px 28px; display: flex; justify-content: space-between; align-items: center; }
    .academy-title { font-size: 18px; font-weight: 700; color: #1b2432; }
    .badge { display: inline-flex; border: 1px solid #4aa84f; border-radius: 4px; overflow: hidden; font-size: 13px; font-weight: 600; }
    .badge-lab { background: #4aa84f; color: #fff; padding: 5px 10px; }
    .badge-state { background: #fff; color: #333; padding: 5px 12px; }
    .badge.not-solved { border-color: #d96b27; }
    .badge.not-solved .badge-lab { background: #d96b27; }
    .solved-banner { background: #e86c25; color: #fff; padding: 12px 28px; font-weight: 600; font-size: 16px; }
    .maincontainer { max-width: 820px; margin: 26px auto; background: #fff; border: 1px solid #e3e7ee; border-radius: 6px; padding: 24px 28px; box-shadow: 0 2px 6px rgba(0,0,0,0.03); }
    .navigation-header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #eee; padding-bottom: 12px; margin-bottom: 18px; flex-wrap: wrap; gap: 10px; }
    .nav-links a { color: #1c6bd6; text-decoration: none; margin-right: 14px; font-size: 14px; }
    .nav-links a:hover { text-decoration: underline; }
    h1, h2 { margin-top: 0; color: #1b2432; }
    form { display: flex; flex-direction: column; gap: 10px; max-width: 360px; }
    label { font-size: 14px; font-weight: 600; }
    input { padding: 8px 10px; border: 1px solid #ccd2dc; border-radius: 4px; font-size: 14px; }
    .button, button { background: #e86c25; color: #fff; border: none; border-radius: 4px; padding: 9px 16px; font-size: 14px; font-weight: 600; cursor: pointer; width: fit-content; text-decoration: none; display: inline-block; }
    .button:hover, button:hover { background: #cf5c19; }
    .notice { padding: 10px 14px; border-radius: 4px; margin: 12px 0; font-size: 14px; }
    .notice.ok { background: #eaf7ec; border: 1px solid #8fd19e; color: #1d5b28; }
    .notice.err { background: #fdecec; border: 1px solid #f2a2a2; color: #8c1d1d; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; }
    th, td { border: 1px solid #e3e7ee; padding: 8px 10px; text-align: left; font-size: 14px; }
    th { background: #f4f6fa; }
    code { background: #f1f4f8; padding: 2px 5px; border-radius: 3px; }
  </style>
</head>
<body>
  <div class="academy-header">
    <div class="academy-title">Partial construction race conditions</div>
    <div class="<?= $badgeClass ?>">
      <span class="badge-lab">LAB</span>
      <span class="badge-state"><?= $badgeText ?></span>
    </div>
  </div>
  <?php if ($solved): ?>
    <div class="solved-banner">Congratulations, you solved the lab!</div>
  <?php endif; ?>
  <section class="maincontainer">
    <div class="container is-page">
      <header class="navigation-header">
        <div class="nav-links">
          <a href="/">Home</a>
          <a href="/register">Register</a>
          <a href="/email">Email client</a>
          <?php if ($user): ?>
            <?php if ($user['role'] === 'admin'): ?>
              <a href="/admin">Admin panel</a>
            <?php endif; ?>
            <a href="/my-account">My account</a>
            <a href="/logout">Log out</a>
          <?php else: ?>
            <a href="/login">My account</a>
          <?php endif; ?>
        </div>
      </header>
    <?php
}

function page_end(): void
{
    ?>
    </div>
  </section>
</body>
</html>
    <?php
}
