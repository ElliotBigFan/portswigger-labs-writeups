<?php
session_start();

const USERS_FILE = '/var/www/data/users.json';
const SOLVED_FILE = '/var/www/data/solved';

function ensure_users(): void
{
    if (!file_exists(USERS_FILE)) {
        file_put_contents(
            USERS_FILE,
            json_encode(
                [
                    'wiener' => [
                        'username' => 'wiener',
                        'password' => 'peter',
                        'email' => 'wiener@example.com',
                    ],
                ],
                JSON_PRETTY_PRINT
            )
        );
    }
}

function users(): array
{
    ensure_users();

    return json_decode((string) file_get_contents(USERS_FILE), true) ?: [];
}

function save_users(array $data): void
{
    file_put_contents(
        USERS_FILE,
        json_encode($data, JSON_PRETTY_PRINT),
        LOCK_EX
    );
}

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function solved(): bool
{
    return file_exists(SOLVED_FILE);
}

function page_start(string $title): void
{
    $pageTitle = $title;
    require '/var/www/html/shared/header.php';
    echo '<link rel="stylesheet" href="/graphql.css"><div class="gql-shell">';
}

function page_end(): void
{
    echo '</div>';
    require '/var/www/html/shared/footer.php';
}

function current_username(): ?string
{
    if (isset($_SESSION['username'])) {
        return (string) $_SESSION['username'];
    }

    if (($_COOKIE['lab_session'] ?? '') === 'victim-session') {
        return 'wiener';
    }

    return null;
}

function nav(): void
{
    echo '<div class="gql-nav">';
    echo '<a href="/">Home</a>';
    echo '<a href="/login.php">Login</a>';
    echo '<a href="/account.php">My account</a>';
    echo '<a href="http://localhost:8404/">Exploit Server</a>';
    echo '</div>';
}

ensure_users();
