<?php
session_start();

const DATA_FILE = '/var/www/data/users.json';
const CIPHER = 'AES-128-CBC';
const LAB_KEY = '0123456789abcdef';
const LAB_IV = '1234567890123456';
const SOLVED_FILE = '/var/www/data/solved';

function ensure_data(): void
{
    if (!file_exists(DATA_FILE)) {
        file_put_contents(
            DATA_FILE,
            json_encode(
                [
                    'wiener' => [
                        'username' => 'wiener',
                        'password' => 'peter',
                    ],
                    'administrator' => [
                        'username' => 'administrator',
                        'password' => 'not-for-you',
                    ],
                ],
                JSON_PRETTY_PRINT
            )
        );
    }
}

function read_users(): array
{
    ensure_data();

    return json_decode((string) file_get_contents(DATA_FILE), true) ?: [];
}

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function lab_solved(): bool
{
    return file_exists(SOLVED_FILE);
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

function encrypt_value(string $plaintext): string
{
    $ciphertext = openssl_encrypt(
        $plaintext,
        CIPHER,
        LAB_KEY,
        OPENSSL_RAW_DATA,
        LAB_IV
    );

    return rawurlencode(base64_encode($ciphertext));
}

function decrypt_value(string $token): string|false
{
    $decoded = base64_decode(rawurldecode($token), true);

    if ($decoded === false) {
        return false;
    }

    return openssl_decrypt(
        $decoded,
        CIPHER,
        LAB_KEY,
        OPENSSL_RAW_DATA,
        LAB_IV
    );
}

function authenticated_user(): ?string
{
    if (isset($_SESSION['username'])) {
        return (string) $_SESSION['username'];
    }

    if (!isset($_COOKIE['stay-logged-in'])) {
        return null;
    }

    $plain = decrypt_value((string) $_COOKIE['stay-logged-in']);

    if ($plain !== false && preg_match('/^(wiener|administrator):\d+$/', $plain, $matches)) {
        return $matches[1];
    }

    return null;
}

function nav(): void
{
    echo '<div class="nav-row">';
    echo '<a href="/">Home</a>';
    echo '<a href="/login.php">Login</a>';
    echo '<a href="/post.php?postId=1">Blog post</a>';

    $user = authenticated_user();

    if ($user) {
        echo '<a href="/admin.php">My account';
        echo $user === 'administrator' ? ' / Admin panel' : '';
        echo '</a>';
    }

    echo '</div>';
}

ensure_data();
