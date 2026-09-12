<?php
session_start();
const TRUSTED_DOMAIN = 'ginandjuice.shop';
const DATA_FILE = '/var/www/data/users.json';
const MAILBOX_FILE = '/var/www/data/mailbox.json';
const SOLVED_FILE = '/var/www/data/solved';

function ensure_data(): void
{
    if (!file_exists(DATA_FILE)) {
        file_put_contents(
            DATA_FILE,
            json_encode(
                [
                    'carlos' => [
                        'username' => 'carlos',
                        'password' => 'not-for-you',
                        'email' => 'carlos@' . TRUSTED_DOMAIN,
                        'active' => true,
                        'role' => 'user',
                    ],
                ],
                JSON_PRETTY_PRINT
            )
        );
    }

    if (!file_exists(MAILBOX_FILE)) {
        file_put_contents(MAILBOX_FILE, '[]');
    }
}

function read_json(string $file): array
{
    ensure_data();
    $data = json_decode((string) file_get_contents($file), true);

    return is_array($data) ? $data : [];
}

function write_json(string $file, array $data): void
{
    file_put_contents(
        $file,
        json_encode($data, JSON_PRETTY_PRINT),
        LOCK_EX
    );
}

function lab_solved(): bool
{
    return file_exists(SOLVED_FILE);
}

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function page_start(string $title): void
{
    $pageTitle = $title;
    require '/var/www/html/shared/header.php';
    echo '<link rel="stylesheet" href="/style.css"><div class="logic-shell">';
}

function page_end(): void
{
    echo '</div>';
    require '/var/www/html/shared/footer.php';
}

function current_user(): ?array
{
    if (!isset($_SESSION['username'])) {
        return null;
    }

    $users = read_json(DATA_FILE);

    return $users[$_SESSION['username']] ?? null;
}

function decode_utf7_q(string $value): string
{
    return str_ireplace(
        ['&AEA-', '&ACA-', '&AGEAYgBj-'],
        ['@', ' ', 'abc'],
        $value
    );
}

function delivery_address(string $raw): string
{
    if (preg_match(
        '/^=\?utf-7\?q\?(.+?)\?=@' . preg_quote(TRUSTED_DOMAIN, '/') . '$/i',
        $raw,
        $matches
    )) {
        return decode_utf7_q($matches[1]);
    }

    return $raw;
}
function trusted_registration(string $raw): bool {
    // VULNERABLE: authorization trusts a raw suffix check, while mail delivery uses a different parser.
    return str_ends_with(strtolower($raw), '@' . TRUSTED_DOMAIN);
}
function header_links(): void
{
    $user = current_user();

    echo '<div class="nav-row">';
    echo '<a href="/">Home</a>';
    echo '<a href="/register.php">Register</a>';
    echo '<a href="/mailbox.php">Email client</a>';

    if ($user) {
        echo '<a href="/admin.php">My account';
        echo $user['role'] === 'admin' ? ' / Admin panel' : '';
        echo '</a>';
    }

    echo '</div>';
}
ensure_data();
