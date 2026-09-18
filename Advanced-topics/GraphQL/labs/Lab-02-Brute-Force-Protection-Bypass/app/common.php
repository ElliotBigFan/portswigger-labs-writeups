<?php
session_start();

const SOLVED_FILE = '/var/www/data/solved';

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

function nav(): void
{
    echo '<div class="gql-nav">';
    echo '<a href="/">Home</a>';
    echo '<a href="/login.php">My account</a>';
    echo '</div>';
}

function gql_json(array $data = [], array $errors = []): never
{
    header('Content-Type: application/json');

    echo json_encode(
        $errors ? ['errors' => $errors] : ['data' => $data],
        JSON_PRETTY_PRINT
    );

    exit;
}
